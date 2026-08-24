"""Collect paper-ready statistics for the proposed packet-backed benchmark.

The script summarizes two construction artifacts:

1. SQLite session databases, which store compressed packet lists keyed by
   bidirectional session identifiers plus the imported public flow-label table.
2. Appended pickle files, where each pickle object is a batch of Pandas
   DataFrames and each DataFrame is one labeled packet-backed flow/session.

Default input paths come from ``config.py``. Use ``--skip_sqlite`` or
``--skip_pkl`` when collecting only one side.
"""

import argparse
import logging
import math
import os
import pickle
import random
import sqlite3
import sys
import time
import zlib
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd
from tqdm import tqdm

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


try:
    from numpy import _core

    sys.modules["numpy.core.numeric"] = _core.numeric
except (AttributeError, ImportError):
    pass


DEFAULT_SQLITE_DBS = [
    (dataset.name, str(dataset.db_path)) for dataset in config.DATASETS.values()
]

DEFAULT_PKL_FILES = [
    ("{}_{}".format(dataset.name, transport.upper()), str(dataset.pkl_path(transport)))
    for dataset in config.DATASETS.values()
    for transport in ("tcp", "udp")
]


LOGGER = logging.getLogger("collect_proposed_dataset_stats")


def setup_logging(log_file=None):
    handlers = [logging.StreamHandler(sys.stdout)]
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_path, mode="w"))

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=handlers,
        force=True,
    )


def query_scalar_logged(conn, description, query):
    LOGGER.info("SQLite query started: %s", description)
    start = time.perf_counter()
    value = safe_query_scalar(conn, query)
    LOGGER.info("SQLite query finished: %s | elapsed=%.2fs", description, time.perf_counter() - start)
    return value


def query_rows_logged(conn, description, query):
    LOGGER.info("SQLite query started: %s", description)
    start = time.perf_counter()
    rows = conn.execute(query).fetchall()
    LOGGER.info(
        "SQLite query finished: %s | rows=%d | elapsed=%.2fs",
        description,
        len(rows),
        time.perf_counter() - start,
    )
    return rows


class RunningStats:
    def __init__(self):
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min_value = None
        self.max_value = None

    def add(self, value):
        if value is None or pd.isna(value):
            return
        value = float(value)
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2
        self.min_value = value if self.min_value is None else min(self.min_value, value)
        self.max_value = value if self.max_value is None else max(self.max_value, value)

    @property
    def std(self):
        if self.count < 2:
            return 0.0
        return math.sqrt(self.m2 / (self.count - 1))

    def as_dict(self, prefix):
        return {
            f"{prefix}_count": self.count,
            f"{prefix}_mean": self.mean if self.count else 0.0,
            f"{prefix}_std": self.std,
            f"{prefix}_min": self.min_value if self.min_value is not None else 0.0,
            f"{prefix}_max": self.max_value if self.max_value is not None else 0.0,
        }


class Reservoir:
    def __init__(self, size, seed):
        self.size = size
        self.random = random.Random(seed)
        self.values = []
        self.seen = 0

    def add(self, value):
        if value is None or pd.isna(value):
            return
        value = float(value)
        self.seen += 1
        if len(self.values) < self.size:
            self.values.append(value)
            return
        idx = self.random.randrange(self.seen)
        if idx < self.size:
            self.values[idx] = value

    def percentile(self, pct):
        if not self.values:
            return 0.0
        values = sorted(self.values)
        pos = (len(values) - 1) * pct / 100.0
        low = int(math.floor(pos))
        high = int(math.ceil(pos))
        if low == high:
            return values[low]
        return values[low] * (high - pos) + values[high] * (pos - low)

    def as_dict(self, prefix):
        return {
            f"{prefix}_p50_sampled": self.percentile(50),
            f"{prefix}_p95_sampled": self.percentile(95),
            f"{prefix}_p99_sampled": self.percentile(99),
            f"{prefix}_sample_size": len(self.values),
            f"{prefix}_sample_seen": self.seen,
        }


def parse_specs(specs, defaults):
    if not specs:
        return defaults

    parsed = []
    for spec in specs:
        if "=" not in spec:
            raise ValueError(f"Expected NAME=/path format, got: {spec}")
        name, path = spec.split("=", 1)
        parsed.append((name, path))
    return parsed


def normalize_dataset_from_name(name, path):
    text = f"{name} {path}".lower()
    if "cicids" in text:
        return "CICIDS2017"
    if "cicddos" in text:
        return "CICDDoS2019"
    if "unsw" in text:
        return "UNSW-NB15"
    return "unknown"


def normalize_transport(value):
    text = str(value).strip().upper()
    if text in {"6", "6.0", "TCP"}:
        return "TCP"
    if text in {"17", "17.0", "UDP"}:
        return "UDP"
    if text in {"1", "1.0", "ICMP"}:
        return "ICMP"
    if "TCP" in text:
        return "TCP"
    if "UDP" in text:
        return "UDP"
    return text or "unknown"


def normalize_label(value):
    text = str(value).strip().lower()
    text = text.replace("–", "-").replace("—", "-")
    return " ".join(text.split()) or "unknown"


def safe_query_scalar(conn, query):
    try:
        return conn.execute(query).fetchone()[0]
    except sqlite3.Error:
        return None


def table_exists(conn, table_name):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def table_columns(conn, table_name):
    return [row[1] for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()]


def collect_sqlite_stats(
    db_specs,
    output_dir,
    decode_packets=False,
    max_decode_sessions=None,
    skip_key_stats=False,
):
    summary_rows = []
    session_proto_rows = []
    flow_label_rows = []
    flow_proto_label_rows = []
    decoded_rows = []

    for name, path in db_specs:
        db_path = Path(path)
        dataset = normalize_dataset_from_name(name, path)
        LOGGER.info("Starting SQLite summary: name=%s dataset=%s path=%s", name, dataset, db_path)
        row = {
            "name": name,
            "dataset": dataset,
            "path": str(db_path),
            "exists": db_path.exists(),
            "size_bytes": db_path.stat().st_size if db_path.exists() else 0,
        }
        if not db_path.exists():
            LOGGER.warning("SQLite DB not found: %s", db_path)
            summary_rows.append(row)
            continue

        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.execute("PRAGMA query_only=ON")
        # Prefer disk-backed temporary storage for large GROUP BY/DISTINCT scans.
        conn.execute("PRAGMA temp_store=FILE")

        row["tables"] = "|".join(
            table_name
            for (table_name,) in query_rows_logged(
                conn,
                f"{name}: list tables",
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
            )
        )

        if table_exists(conn, "sessions"):
            LOGGER.info("Collecting sessions-table stats for %s", name)
            session_cols = table_columns(conn, "sessions")
            row["session_rows"] = query_scalar_logged(conn, f"{name}: sessions row count", "SELECT COUNT(*) FROM sessions")
            row["session_blob_avg_bytes"] = query_scalar_logged(
                conn,
                f"{name}: average compressed session blob bytes",
                "SELECT AVG(LENGTH(packet_data)) FROM sessions",
            )
            row["session_blob_total_bytes"] = query_scalar_logged(
                conn,
                f"{name}: total compressed session blob bytes",
                "SELECT SUM(LENGTH(packet_data)) FROM sessions",
            )
            if "proto" in session_cols:
                for proto, count in query_rows_logged(
                    conn,
                    f"{name}: session counts by protocol",
                    "SELECT proto, COUNT(*) FROM sessions GROUP BY proto ORDER BY proto",
                ):
                    session_proto_rows.append(
                        {
                            "name": name,
                            "dataset": dataset,
                            "proto": normalize_transport(proto),
                            "sessions": int(count),
                        }
                    )

            if decode_packets:
                LOGGER.info("Decoding SQLite packet blobs for %s; this can be slow.", name)
                stats = RunningStats()
                decoded_count = 0
                total_packets = 0
                query = "SELECT proto, packet_data FROM sessions"
                if max_decode_sessions is not None:
                    query += f" LIMIT {int(max_decode_sessions)}"
                for proto, blob in tqdm(
                    conn.execute(query),
                    desc=f"Decoding sessions {name}",
                    unit="session",
                ):
                    try:
                        packets = pickle.loads(zlib.decompress(blob))
                    except Exception:
                        continue
                    packet_count = len(packets)
                    decoded_count += 1
                    total_packets += packet_count
                    stats.add(packet_count)
                decoded_row = {
                    "name": name,
                    "dataset": dataset,
                    "decoded_sessions": decoded_count,
                    "decoded_packets": total_packets,
                    "max_decode_sessions": max_decode_sessions,
                }
                decoded_row.update(stats.as_dict("packets_per_session"))
                decoded_rows.append(decoded_row)
                LOGGER.info(
                    "Decoded SQLite packet blobs for %s | sessions=%d | packets=%d",
                    name,
                    decoded_count,
                    total_packets,
                )

        if table_exists(conn, "flow_ids"):
            LOGGER.info("Collecting flow_ids-table stats for %s", name)
            flow_cols = table_columns(conn, "flow_ids")
            row["flow_id_rows"] = query_scalar_logged(conn, f"{name}: flow_ids row count", "SELECT COUNT(*) FROM flow_ids")
            duration_col = None
            if "duration" in flow_cols:
                duration_col = "duration"
            elif "dur" in flow_cols:
                duration_col = "dur"

            if "label" in flow_cols:
                row["flow_id_label_count"] = query_scalar_logged(
                    conn,
                    f"{name}: distinct flow labels",
                    "SELECT COUNT(DISTINCT label) FROM flow_ids",
                )
                label_select = "label, COUNT(*)"
                if duration_col:
                    label_select += f", AVG({duration_col}), MIN({duration_col}), MAX({duration_col})"
                for result in query_rows_logged(
                    conn,
                    f"{name}: flow rows by label",
                    f"SELECT {label_select} FROM flow_ids GROUP BY label ORDER BY COUNT(*) DESC",
                ):
                    label, count, *duration_values = result
                    label_row = {
                        "name": name,
                        "dataset": dataset,
                        "label": normalize_label(label),
                        "flow_rows": int(count),
                    }
                    if duration_col:
                        label_row.update(
                            {
                                "duration_mean": duration_values[0],
                                "duration_min": duration_values[1],
                                "duration_max": duration_values[2],
                            }
                        )
                    flow_label_rows.append(label_row)

            if "protocol_m" in flow_cols:
                row["flow_id_proto_count"] = query_scalar_logged(
                    conn,
                    f"{name}: distinct flow protocols",
                    "SELECT COUNT(DISTINCT protocol_m) FROM flow_ids",
                )
                proto_label_select = "protocol_m, label, COUNT(*)"
                if duration_col:
                    proto_label_select += f", AVG({duration_col}), MIN({duration_col}), MAX({duration_col})"
                for result in query_rows_logged(
                    conn,
                    f"{name}: flow rows by protocol and label",
                    f"SELECT {proto_label_select} FROM flow_ids GROUP BY protocol_m, label",
                ):
                    proto, label, count, *duration_values = result
                    proto_label_row = {
                        "name": name,
                        "dataset": dataset,
                        "proto": normalize_transport(proto),
                        "label": normalize_label(label),
                        "flow_rows": int(count),
                    }
                    if duration_col:
                        proto_label_row.update(
                            {
                                "duration_mean": duration_values[0],
                                "duration_min": duration_values[1],
                                "duration_max": duration_values[2],
                            }
                        )
                    flow_proto_label_rows.append(proto_label_row)

            key_cols = ["srcip", "sport", "dstip", "dsport", "protocol_m"]
            if skip_key_stats:
                LOGGER.info("Skipping expensive flow key stats for %s because --skip_sqlite_key_stats is set.", name)
                row["flow_id_key_stats_skipped"] = True
            elif all(col in flow_cols for col in key_cols):
                key_expr = "srcip || ':' || sport || '-' || dstip || ':' || dsport || '-' || protocol_m"
                row["flow_id_directional_unique_keys"] = query_scalar_logged(
                    conn,
                    f"{name}: distinct directional flow keys",
                    f"SELECT COUNT(DISTINCT {key_expr}) FROM flow_ids",
                )
                if "label" in flow_cols:
                    row["flow_id_directional_mixed_label_keys"] = query_scalar_logged(
                        conn,
                        f"{name}: mixed-label directional flow keys",
                        """
                        SELECT COUNT(*) FROM (
                            SELECT srcip, sport, dstip, dsport, protocol_m
                            FROM flow_ids
                            GROUP BY srcip, sport, dstip, dsport, protocol_m
                            HAVING COUNT(DISTINCT label) > 1
                        )
                        """,
                    )

            if "duration" in flow_cols:
                row["flow_duration_mean"] = query_scalar_logged(conn, f"{name}: mean flow duration", "SELECT AVG(duration) FROM flow_ids")
                row["flow_duration_max"] = query_scalar_logged(conn, f"{name}: max flow duration", "SELECT MAX(duration) FROM flow_ids")
            if "dur" in flow_cols:
                row["flow_duration_mean"] = query_scalar_logged(conn, f"{name}: mean flow duration", "SELECT AVG(dur) FROM flow_ids")
                row["flow_duration_max"] = query_scalar_logged(conn, f"{name}: max flow duration", "SELECT MAX(dur) FROM flow_ids")

            for time_col in ("stime_flow", "stime", "stime_utc_p_4_ts"):
                if time_col in flow_cols:
                    row[f"{time_col}_min"] = query_scalar_logged(conn, f"{name}: minimum {time_col}", f"SELECT MIN({time_col}) FROM flow_ids")
                    row[f"{time_col}_max"] = query_scalar_logged(conn, f"{name}: maximum {time_col}", f"SELECT MAX({time_col}) FROM flow_ids")

        conn.close()
        summary_rows.append(row)
        LOGGER.info("Finished SQLite summary: %s", name)

    write_csv(output_dir / "sqlite_db_summary.csv", summary_rows)
    write_csv(output_dir / "sqlite_session_proto_counts.csv", session_proto_rows)
    write_csv(output_dir / "sqlite_flow_label_counts.csv", flow_label_rows)
    write_csv(output_dir / "sqlite_flow_proto_label_counts.csv", flow_proto_label_rows)
    if decode_packets:
        write_csv(output_dir / "sqlite_decoded_session_packet_summary.csv", decoded_rows)

    return summary_rows, flow_label_rows, session_proto_rows


def first_existing_column(df, candidates):
    for candidate in candidates:
        if candidate in df.columns:
            return candidate
    return None


def flow_label(flow_df):
    label_col = first_existing_column(flow_df, ("label", "Label", "attack_cat"))
    if not label_col:
        return "unknown", False
    labels = [
        normalize_label(value)
        for value in flow_df[label_col].dropna().unique().tolist()
        if normalize_label(value) != "unknown"
    ]
    labels = sorted(set(labels))
    if not labels:
        return "unknown", False
    if len(labels) > 1:
        return "|".join(labels), True
    return labels[0], False


def flow_transport(flow_df, fallback):
    transport_col = first_existing_column(flow_df, ("transport", "protocol_m", "Protocol", "IP Proto"))
    if transport_col:
        values = flow_df[transport_col].dropna().unique().tolist()
        if values:
            return normalize_transport(values[0])
    return fallback


def infer_transport_from_path(path):
    text = str(path).lower()
    if "tcp" in text:
        return "TCP"
    if "udp" in text:
        return "UDP"
    return "unknown"


def new_pkl_summary_group(sample_size, seed):
    return {
        "flows": 0,
        "packets": 0,
        "mixed_label_flows": 0,
        "missing_label_flows": 0,
        "payload_packets": 0,
        "payload_bytes": 0,
        "labels": set(),
        "packet_stats": RunningStats(),
        "packet_sample": Reservoir(sample_size, seed),
        "duration_stats": RunningStats(),
        "duration_sample": Reservoir(sample_size, seed),
    }


def update_pkl_summary_group(
    group,
    label,
    packet_count,
    payload_packets,
    payload_bytes,
    is_mixed,
    duration,
):
    group["flows"] += 1
    group["packets"] += packet_count
    group["mixed_label_flows"] += int(is_mixed)
    group["missing_label_flows"] += int(label == "unknown")
    group["payload_packets"] += payload_packets
    group["payload_bytes"] += payload_bytes
    group["labels"].add(label)
    group["packet_stats"].add(packet_count)
    group["packet_sample"].add(packet_count)
    if duration is not None:
        group["duration_stats"].add(duration)
        group["duration_sample"].add(duration)


def pkl_summary_group_row(values):
    row = {
        "flows": values["flows"],
        "packets": values["packets"],
        "mixed_label_flows": values["mixed_label_flows"],
        "missing_label_flows": values["missing_label_flows"],
        "payload_packets": values["payload_packets"],
        "payload_bytes": values["payload_bytes"],
    }
    row.update(values["packet_stats"].as_dict("packets_per_flow"))
    row.update(values["packet_sample"].as_dict("packets_per_flow"))
    row.update(values["duration_stats"].as_dict("duration_seconds"))
    row.update(values["duration_sample"].as_dict("duration_seconds"))
    return row


def collect_pkl_stats(pkl_specs, output_dir, sample_size, seed, max_batches=None):
    file_rows = []
    label_counts = Counter()
    dataset_label_counts = Counter()
    transport_counts = Counter()
    dataset_transport_counts = Counter()
    dataset_transport_summary = defaultdict(lambda: new_pkl_summary_group(sample_size, seed))
    dataset_label_summary = defaultdict(lambda: new_pkl_summary_group(sample_size, seed))
    dataset_transport_label_summary = defaultdict(lambda: new_pkl_summary_group(sample_size, seed))

    for name, path in pkl_specs:
        pkl_path = Path(path)
        dataset = normalize_dataset_from_name(name, path)
        fallback_transport = infer_transport_from_path(path)
        LOGGER.info("Starting PKL summary: name=%s dataset=%s path=%s", name, dataset, pkl_path)
        file_summary = {
            "name": name,
            "dataset": dataset,
            "path": str(pkl_path),
            "exists": pkl_path.exists(),
            "size_bytes": pkl_path.stat().st_size if pkl_path.exists() else 0,
            "fallback_transport": fallback_transport,
            "batches": 0,
            "flows": 0,
            "packets": 0,
            "empty_flows": 0,
            "mixed_label_flows": 0,
            "missing_label_flows": 0,
            "payload_packets": 0,
            "payload_bytes": 0,
        }
        packet_stats = RunningStats()
        packet_sample = Reservoir(sample_size, seed)
        duration_stats = RunningStats()
        duration_sample = Reservoir(sample_size, seed)
        labels_seen = set()
        transports_seen = set()
        first_ts = None
        last_ts = None

        if not pkl_path.exists():
            LOGGER.warning("PKL file not found: %s", pkl_path)
            file_rows.append(file_summary)
            continue

        with open(pkl_path, "rb") as handle:
            with tqdm(desc=f"Reading {pkl_path.name}", unit="batch") as progress:
                while True:
                    if max_batches is not None and file_summary["batches"] >= max_batches:
                        break
                    try:
                        batch = pickle.load(handle)
                    except EOFError:
                        break

                    file_summary["batches"] += 1
                    if not isinstance(batch, list):
                        batch = [batch]

                    for flow_df in batch:
                        if flow_df is None or not isinstance(flow_df, pd.DataFrame) or flow_df.empty:
                            file_summary["empty_flows"] += 1
                            continue

                        label, is_mixed = flow_label(flow_df)
                        transport = flow_transport(flow_df, fallback_transport)
                        packet_count = len(flow_df)
                        file_summary["flows"] += 1
                        file_summary["packets"] += packet_count
                        packet_stats.add(packet_count)
                        packet_sample.add(packet_count)
                        labels_seen.add(label)
                        transports_seen.add(transport)
                        label_counts[(dataset, transport, label)] += 1
                        dataset_label_counts[(dataset, label)] += 1
                        transport_counts[(dataset, transport)] += 1
                        dataset_transport_counts[(dataset, transport)] += packet_count

                        if is_mixed:
                            file_summary["mixed_label_flows"] += 1
                        if label == "unknown":
                            file_summary["missing_label_flows"] += 1

                        duration = flow_duration_seconds(flow_df)
                        if duration is not None:
                            duration_stats.add(duration)
                            duration_sample.add(duration)

                        ts_min, ts_max = flow_time_range(flow_df)
                        if ts_min is not None:
                            first_ts = ts_min if first_ts is None else min(first_ts, ts_min)
                        if ts_max is not None:
                            last_ts = ts_max if last_ts is None else max(last_ts, ts_max)

                        payload_packets, payload_bytes = payload_stats(flow_df)
                        file_summary["payload_packets"] += payload_packets
                        file_summary["payload_bytes"] += payload_bytes

                        update_pkl_summary_group(
                            dataset_transport_summary[(dataset, transport)],
                            label,
                            packet_count,
                            payload_packets,
                            payload_bytes,
                            is_mixed,
                            duration,
                        )
                        update_pkl_summary_group(
                            dataset_label_summary[(dataset, label)],
                            label,
                            packet_count,
                            payload_packets,
                            payload_bytes,
                            is_mixed,
                            duration,
                        )
                        update_pkl_summary_group(
                            dataset_transport_label_summary[(dataset, transport, label)],
                            label,
                            packet_count,
                            payload_packets,
                            payload_bytes,
                            is_mixed,
                            duration,
                        )

                    progress.update(1)
                    progress.set_postfix(flows=file_summary["flows"], packets=file_summary["packets"])

        file_summary["unique_labels"] = len(labels_seen)
        file_summary["labels"] = "|".join(sorted(labels_seen))
        file_summary["transports"] = "|".join(sorted(transports_seen))
        file_summary["first_timestamp"] = first_ts
        file_summary["last_timestamp"] = last_ts
        file_summary.update(packet_stats.as_dict("packets_per_flow"))
        file_summary.update(packet_sample.as_dict("packets_per_flow"))
        file_summary.update(duration_stats.as_dict("duration_seconds"))
        file_summary.update(duration_sample.as_dict("duration_seconds"))
        file_rows.append(file_summary)
        LOGGER.info(
            "Finished PKL summary: %s | batches=%d | flows=%d | packets=%d | labels=%d",
            name,
            file_summary["batches"],
            file_summary["flows"],
            file_summary["packets"],
            file_summary["unique_labels"],
        )

    label_rows = [
        {
            "dataset": dataset,
            "transport": transport,
            "label": label,
            "flows": count,
        }
        for (dataset, transport, label), count in sorted(label_counts.items())
    ]
    dataset_label_rows = [
        {"dataset": dataset, "label": label, "flows": count}
        for (dataset, label), count in sorted(dataset_label_counts.items())
    ]
    transport_rows = [
        {
            "dataset": dataset,
            "transport": transport,
            "flows": transport_counts[(dataset, transport)],
            "packets": dataset_transport_counts[(dataset, transport)],
        }
        for dataset, transport in sorted(transport_counts)
    ]
    dataset_transport_rows = []
    for (dataset, transport), values in sorted(dataset_transport_summary.items()):
        row = {
            "dataset": dataset,
            "transport": transport,
            "unique_labels": len(values["labels"]),
            "labels": "|".join(sorted(values["labels"])),
        }
        row.update(pkl_summary_group_row(values))
        dataset_transport_rows.append(row)

    dataset_label_summary_rows = []
    for (dataset, label), values in sorted(dataset_label_summary.items()):
        row = {"dataset": dataset, "label": label}
        row.update(pkl_summary_group_row(values))
        dataset_label_summary_rows.append(row)

    dataset_transport_label_summary_rows = []
    for (dataset, transport, label), values in sorted(dataset_transport_label_summary.items()):
        row = {"dataset": dataset, "transport": transport, "label": label}
        row.update(pkl_summary_group_row(values))
        dataset_transport_label_summary_rows.append(row)

    write_csv(output_dir / "pkl_file_summary.csv", file_rows)
    write_csv(output_dir / "pkl_label_counts.csv", label_rows)
    write_csv(output_dir / "pkl_dataset_label_counts.csv", dataset_label_rows)
    write_csv(output_dir / "pkl_dataset_label_summary.csv", dataset_label_summary_rows)
    write_csv(output_dir / "pkl_dataset_transport_label_summary.csv", dataset_transport_label_summary_rows)
    write_csv(output_dir / "pkl_transport_counts.csv", transport_rows)
    write_csv(output_dir / "pkl_dataset_transport_summary.csv", dataset_transport_rows)
    return file_rows, dataset_transport_rows, dataset_label_summary_rows


def flow_time_range(flow_df):
    if "Timestamp_float" in flow_df.columns:
        values = pd.to_numeric(flow_df["Timestamp_float"], errors="coerce").dropna()
        if not values.empty:
            return float(values.min()), float(values.max())
    if "Timestamp" in flow_df.columns:
        values = pd.to_datetime(flow_df["Timestamp"], errors="coerce").dropna()
        if not values.empty:
            seconds = values.astype("int64") / 1e9
            return float(seconds.min()), float(seconds.max())
    return None, None


def flow_duration_seconds(flow_df):
    ts_min, ts_max = flow_time_range(flow_df)
    if ts_min is None or ts_max is None:
        return None
    return max(0.0, ts_max - ts_min)


def payload_stats(flow_df):
    if "Payload Length" not in flow_df.columns:
        return 0, 0
    payload_lengths = pd.to_numeric(flow_df["Payload Length"], errors="coerce").fillna(0)
    payload_packets = int((payload_lengths > 0).sum())
    payload_bytes = int(payload_lengths[payload_lengths > 0].sum())
    return payload_packets, payload_bytes


def write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)
    LOGGER.info("Wrote CSV: %s | rows=%d", path, len(rows))


def write_markdown(output_dir, sqlite_rows, pkl_transport_rows, pkl_label_rows):
    lines = []
    lines.append("# Proposed Dataset Statistics\n")
    lines.append("## SQLite Database Summary\n")
    if sqlite_rows:
        df = pd.DataFrame(sqlite_rows)
        cols = [
            "dataset",
            "size_bytes",
            "session_rows",
            "flow_id_rows",
            "flow_id_label_count",
            "flow_id_directional_unique_keys",
            "flow_id_directional_mixed_label_keys",
        ]
        cols = [col for col in cols if col in df.columns]
        lines.append(frame_to_markdown(df[cols]))
        lines.append("")

    lines.append("## Packet-Backed Pickle Summary by Dataset and Transport\n")
    if pkl_transport_rows:
        df = pd.DataFrame(pkl_transport_rows)
        cols = [
            "dataset",
            "transport",
            "flows",
            "packets",
            "unique_labels",
            "payload_packets",
            "packets_per_flow_mean",
            "packets_per_flow_p95_sampled",
            "mixed_label_flows",
        ]
        cols = [col for col in cols if col in df.columns]
        lines.append(frame_to_markdown(df[cols]))
        lines.append("")

    lines.append("## Packet-Backed Pickle Label Coverage\n")
    if pkl_label_rows:
        df = pd.DataFrame(pkl_label_rows)
        cols = [
            "dataset",
            "label",
            "flows",
            "packets",
            "payload_packets",
            "payload_bytes",
            "packets_per_flow_mean",
            "duration_seconds_mean",
        ]
        cols = [col for col in cols if col in df.columns]
        lines.append(frame_to_markdown(df[cols]))
        lines.append("")

    path = output_dir / "proposed_dataset_stats.md"
    path.write_text("\n".join(lines))
    LOGGER.info("Wrote Markdown summary: %s", path)


def frame_to_markdown(df):
    if df.empty:
        return "_No rows._"
    columns = list(df.columns)
    rows = []
    rows.append("| " + " | ".join(columns) + " |")
    rows.append("| " + " | ".join(["---"] * len(columns)) + " |")
    for _, row in df.iterrows():
        values = [format_markdown_value(row[col]) for col in columns]
        rows.append("| " + " | ".join(values) + " |")
    return "\n".join(rows)


def format_markdown_value(value):
    if pd.isna(value):
        return ""
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value).replace("|", "\\|")


def write_latex(output_dir, sqlite_rows, pkl_transport_rows, pkl_label_rows):
    lines = []
    if pkl_transport_rows:
        df = pd.DataFrame(pkl_transport_rows)
        cols = ["dataset", "transport", "flows", "packets", "unique_labels", "packets_per_flow_mean"]
        cols = [col for col in cols if col in df.columns]
        lines.append("% Packet-backed proposed dataset summary")
        lines.append(frame_to_latex(df[cols]))
    if pkl_label_rows:
        df = pd.DataFrame(pkl_label_rows)
        cols = ["dataset", "label", "flows", "packets", "payload_packets", "payload_bytes"]
        cols = [col for col in cols if col in df.columns]
        lines.append("% Packet-backed proposed dataset attack-label summary")
        lines.append(frame_to_latex(df[cols]))
    if sqlite_rows:
        df = pd.DataFrame(sqlite_rows)
        cols = ["dataset", "session_rows", "flow_id_rows", "flow_id_label_count"]
        cols = [col for col in cols if col in df.columns]
        lines.append("% SQLite construction summary")
        lines.append(frame_to_latex(df[cols]))
    path = output_dir / "proposed_dataset_stats_tables.tex"
    path.write_text("\n\n".join(lines))
    LOGGER.info("Wrote LaTeX tables: %s", path)


def frame_to_latex(df):
    if df.empty:
        return "% No rows."
    columns = list(df.columns)
    align = "l" * len(columns)
    lines = [f"\\begin{{tabular}}{{{align}}}", "\\hline"]
    lines.append(" & ".join(latex_escape(str(col)) for col in columns) + r" \\")
    lines.append("\\hline")
    for _, row in df.iterrows():
        values = [latex_escape(format_latex_value(row[col])) for col in columns]
        lines.append(" & ".join(values) + r" \\")
    lines.append("\\hline")
    lines.append("\\end{tabular}")
    return "\n".join(lines)


def format_latex_value(value):
    if pd.isna(value):
        return ""
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def latex_escape(value):
    return (
        value.replace("\\", r"\textbackslash{}")
        .replace("&", r"\&")
        .replace("%", r"\%")
        .replace("$", r"\$")
        .replace("#", r"\#")
        .replace("_", r"\_")
        .replace("{", r"\{")
        .replace("}", r"\}")
        .replace("~", r"\textasciitilde{}")
        .replace("^", r"\textasciicircum{}")
    )


def main():
    parser = argparse.ArgumentParser(
        description="Collect statistics for the proposed packet-backed dataset from SQLite DBs and appended pickle files."
    )
    parser.add_argument("--sqlite", action="append", help="SQLite DB spec as NAME=/path/to/db. Can be repeated.")
    parser.add_argument("--pkl", action="append", help="Pickle file spec as NAME=/path/to/file.pkl. Can be repeated.")
    parser.add_argument("--output_dir", default=str(config.STATS_DIR), help="Directory for stats CSV/Markdown outputs.")
    parser.add_argument("--skip_sqlite", action="store_true", help="Skip SQLite DB summaries.")
    parser.add_argument("--skip_pkl", action="store_true", help="Skip appended pickle summaries.")
    parser.add_argument("--decode_sqlite_packets", action="store_true", help="Decompress SQLite session blobs to count packets. Slow.")
    parser.add_argument("--max_decode_sessions", type=int, help="Optional cap for SQLite session blob decoding.")
    parser.add_argument(
        "--skip_sqlite_key_stats",
        action="store_true",
        help="Skip expensive DISTINCT/GROUP BY stats over flow_ids session keys.",
    )
    parser.add_argument("--max_pkl_batches", type=int, help="Optional cap for smoke-testing pickle summary.")
    parser.add_argument("--sample_size", type=int, default=200000, help="Reservoir size for approximate p50/p95/p99 statistics.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--log_file", help="Optional log file path.")
    args = parser.parse_args()

    setup_logging(args.log_file)
    LOGGER.info("Starting proposed dataset statistics collection.")
    LOGGER.info("Arguments: %s", vars(args))

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    sqlite_rows = []
    pkl_transport_rows = []
    pkl_label_rows = []

    if not args.skip_sqlite:
        db_specs = parse_specs(args.sqlite, DEFAULT_SQLITE_DBS)
        sqlite_rows, _, _ = collect_sqlite_stats(
            db_specs,
            output_dir,
            decode_packets=args.decode_sqlite_packets,
            max_decode_sessions=args.max_decode_sessions,
            skip_key_stats=args.skip_sqlite_key_stats,
        )

    if not args.skip_pkl:
        pkl_specs = parse_specs(args.pkl, DEFAULT_PKL_FILES)
        _, pkl_transport_rows, pkl_label_rows = collect_pkl_stats(
            pkl_specs,
            output_dir,
            sample_size=args.sample_size,
            seed=args.seed,
            max_batches=args.max_pkl_batches,
        )

    write_markdown(output_dir, sqlite_rows, pkl_transport_rows, pkl_label_rows)
    write_latex(output_dir, sqlite_rows, pkl_transport_rows, pkl_label_rows)
    LOGGER.info("Finished proposed dataset statistics collection. Output directory: %s", output_dir)
    print(f"Wrote statistics to {output_dir}")


if __name__ == "__main__":
    main()
