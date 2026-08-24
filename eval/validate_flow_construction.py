import argparse
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from tqdm import tqdm

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


DATASET_LABELS = {
    "cicids2017": "CICIDS2017",
    "unsw": "UNSW-NB15",
    "unsw-nb15": "UNSW-NB15",
    "cicddos2019": "CICDDoS2019",
}


OFFICIAL_COLUMNS = {
    "CICIDS2017": {
        "src": "source ip",
        "sport": "source port",
        "dst": "destination ip",
        "dport": "destination port",
        "proto": "protocol",
        "label": "label",
        "fwd_packets": "total fwd packets",
        "bwd_packets": "total backward packets",
    },
    "CICDDoS2019": {
        "src": "source ip",
        "sport": "source port",
        "dst": "destination ip",
        "dport": "destination port",
        "proto": "protocol",
        "label": "label",
        "fwd_packets": "total fwd packets",
        "bwd_packets": "total backward packets",
    },
    "UNSW-NB15": {
        "src": "srcip",
        "sport": "sport",
        "dst": "dstip",
        "dport": "dsport",
        "proto": "proto",
        "label": "attack_cat",
        "fwd_packets": "spkts",
        "bwd_packets": "dpkts",
    },
}


def normalize_name(value: Any) -> str:
    return " ".join(str(value).split()).strip().lower()


def canonical_dataset(value: str) -> str:
    key = str(value).strip().lower()
    if key not in DATASET_LABELS:
        raise ValueError(f"Unsupported dataset: {value}")
    return DATASET_LABELS[key]


def normalize_dataset_value(value: Any) -> str:
    key = str(value).strip().lower()
    return DATASET_LABELS.get(key, str(value).strip())


def normalize_label_series(series: pd.Series) -> pd.Series:
    return series.astype(str).str.strip().str.lower().replace({"nan": "unknown", "": "unknown"})


def normalize_transport_series(series: pd.Series) -> pd.Series:
    text = series.astype(str).str.strip().str.lower()
    return np.select(
        [
            text.isin(["6", "6.0", "tcp"]),
            text.isin(["17", "17.0", "udp"]),
            text.isin(["1", "1.0", "icmp"]),
        ],
        ["TCP", "UDP", "ICMP"],
        default=text.str.upper(),
    )


def coerce_port_series(series: pd.Series) -> pd.Series:
    text = series.astype(str).str.strip()
    is_hex = text.str.startswith("0x", na=False)
    out = pd.to_numeric(text.where(~is_hex), errors="coerce")
    if is_hex.any():
        out.loc[is_hex] = text.loc[is_hex].map(lambda value: int(value, 16))
    return out.fillna(0).astype("int64")


def build_session_keys(df: pd.DataFrame) -> pd.Series:
    src = df["src"].astype(str).str.strip()
    dst = df["dst"].astype(str).str.strip()
    sport = coerce_port_series(df["sport"])
    dport = coerce_port_series(df["dport"])
    transport = normalize_transport_series(df["proto"])

    choose_forward = (src < dst) | ((src == dst) & (sport <= dport))
    key_src = src.where(choose_forward, dst)
    key_sport = sport.where(choose_forward, dport)
    key_dst = dst.where(choose_forward, src)
    key_dport = dport.where(choose_forward, sport)

    return (
        pd.Series(transport, index=df.index)
        + "-"
        + key_src
        + ":"
        + key_sport.astype(str)
        + "-"
        + key_dst
        + ":"
        + key_dport.astype(str)
    )


def resolve_official_usecols(csv_path: Path, dataset: str) -> dict[str, str]:
    columns = pd.read_csv(csv_path, nrows=0).columns
    normalized_to_actual = {normalize_name(column): column for column in columns}
    config = OFFICIAL_COLUMNS[dataset]
    missing = [name for name in config.values() if name not in normalized_to_actual]
    if missing:
        raise ValueError(f"{csv_path} is missing expected columns after normalization: {missing}")
    return {canonical: normalized_to_actual[normalized] for canonical, normalized in config.items()}


def update_aggregates(
    frame: pd.DataFrame,
    rows_by_key: Counter,
    packets_by_key: Counter,
    labels_by_key: dict[str, set[str]],
) -> None:
    if frame.empty:
        return

    grouped = frame.groupby("session_key", sort=False)["packet_count"].agg(["size", "sum"])
    rows_by_key.update(grouped["size"].astype(int).to_dict())
    for key, value in grouped["sum"].items():
        packets_by_key[key] += float(value)

    labels = frame.groupby("session_key", sort=False)["label"].unique()
    for key, values in labels.items():
        labels_by_key[key].update(str(value) for value in values)


def aggregate_official_csv(
    csv_path: Path,
    dataset: str,
    chunksize: int,
    max_rows: int | None,
) -> tuple[Counter, Counter, dict[str, set[str]]]:
    column_map = resolve_official_usecols(csv_path, dataset)
    usecols = list(column_map.values())
    rename_map = {actual: canonical for canonical, actual in column_map.items()}

    rows_by_key: Counter = Counter()
    packets_by_key: Counter = Counter()
    labels_by_key: dict[str, set[str]] = defaultdict(set)
    rows_seen = 0

    reader = pd.read_csv(csv_path, usecols=usecols, chunksize=chunksize, low_memory=False)
    with tqdm(desc=f"Reading official {dataset}", unit="rows") as progress:
        for chunk in reader:
            if max_rows is not None:
                remaining = max_rows - rows_seen
                if remaining <= 0:
                    break
                chunk = chunk.iloc[:remaining].copy()

            input_rows = len(chunk)
            chunk = chunk.rename(columns=rename_map)
            chunk["transport"] = normalize_transport_series(chunk["proto"])
            chunk = chunk[chunk["transport"].isin(["TCP", "UDP"])].copy()
            chunk["proto"] = chunk["transport"]
            if chunk.empty:
                rows_seen += input_rows
                progress.update(input_rows)
                continue

            chunk["session_key"] = build_session_keys(chunk)
            chunk["label"] = normalize_label_series(chunk["label"])
            fwd_packets = pd.to_numeric(chunk["fwd_packets"], errors="coerce").fillna(0)
            bwd_packets = pd.to_numeric(chunk["bwd_packets"], errors="coerce").fillna(0)
            chunk["packet_count"] = fwd_packets + bwd_packets

            update_aggregates(
                chunk[["session_key", "label", "packet_count"]],
                rows_by_key,
                packets_by_key,
                labels_by_key,
            )

            rows_seen += input_rows
            progress.update(input_rows)

    return rows_by_key, packets_by_key, labels_by_key


def aggregate_proposed_features(
    feature_csv: Path,
    dataset: str,
    chunksize: int,
) -> tuple[Counter, Counter, dict[str, set[str]]]:
    rows_by_key: Counter = Counter()
    packets_by_key: Counter = Counter()
    labels_by_key: dict[str, set[str]] = defaultdict(set)
    usecols = ["dataset", "session_key", "packet_count", "Label", "transport"]

    reader = pd.read_csv(feature_csv, usecols=usecols, chunksize=chunksize, low_memory=False)
    with tqdm(desc=f"Reading proposed {dataset}", unit="rows") as progress:
        for chunk in reader:
            chunk = chunk[chunk["dataset"].map(normalize_dataset_value) == dataset].copy()
            chunk = chunk[chunk["transport"].isin(["TCP", "UDP"])].copy()
            if chunk.empty:
                continue

            chunk = chunk.rename(columns={"Label": "label"})
            chunk["label"] = normalize_label_series(chunk["label"])
            chunk["packet_count"] = pd.to_numeric(chunk["packet_count"], errors="coerce").fillna(0)

            update_aggregates(
                chunk[["session_key", "label", "packet_count"]],
                rows_by_key,
                packets_by_key,
                labels_by_key,
            )
            progress.update(len(chunk))

    return rows_by_key, packets_by_key, labels_by_key


def distribution(values: list[int]) -> dict[str, float]:
    if not values:
        return {"mean": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
    arr = np.asarray(values, dtype=float)
    return {
        "mean": float(np.mean(arr)),
        "p50": float(np.percentile(arr, 50)),
        "p95": float(np.percentile(arr, 95)),
        "max": float(np.max(arr)),
    }


def labels_to_text(labels: set[str]) -> str:
    return "|".join(sorted(labels))


def build_summary(
    dataset: str,
    official_csv: Path,
    official_rows: Counter,
    official_packets: Counter,
    official_labels: dict[str, set[str]],
    proposed_rows: Counter,
    proposed_packets: Counter,
    proposed_labels: dict[str, set[str]],
    max_official_rows: int | None,
) -> dict[str, Any]:
    official_keys = set(official_rows)
    proposed_keys = set(proposed_rows)
    overlap = official_keys & proposed_keys

    official_dist = distribution(list(official_rows.values()))
    proposed_dist = distribution(list(proposed_rows.values()))
    official_fragmented = [key for key, count in official_rows.items() if count > 1]
    proposed_multiflow = [key for key, count in proposed_rows.items() if count > 1]

    return {
        "dataset": dataset,
        "official_csv": str(official_csv),
        "official_source": "row_capped" if max_official_rows else "input_file",
        "official_rows_read": int(sum(official_rows.values())),
        "official_unique_session_keys": int(len(official_rows)),
        "official_fragmented_session_keys": int(len(official_fragmented)),
        "official_fragmented_session_pct": len(official_fragmented) / max(len(official_rows), 1),
        "official_rows_in_fragmented_sessions": int(sum(official_rows[key] for key in official_fragmented)),
        "official_mixed_label_session_keys": int(sum(len(labels) > 1 for labels in official_labels.values())),
        "official_rows_per_session_mean": official_dist["mean"],
        "official_rows_per_session_p50": official_dist["p50"],
        "official_rows_per_session_p95": official_dist["p95"],
        "official_rows_per_session_max": official_dist["max"],
        "proposed_flows": int(sum(proposed_rows.values())),
        "proposed_unique_session_keys": int(len(proposed_rows)),
        "proposed_multi_flow_session_keys": int(len(proposed_multiflow)),
        "proposed_multi_flow_session_pct": len(proposed_multiflow) / max(len(proposed_rows), 1),
        "proposed_mixed_label_session_keys": int(sum(len(labels) > 1 for labels in proposed_labels.values())),
        "proposed_flows_per_session_mean": proposed_dist["mean"],
        "proposed_flows_per_session_p50": proposed_dist["p50"],
        "proposed_flows_per_session_p95": proposed_dist["p95"],
        "proposed_flows_per_session_max": proposed_dist["max"],
        "overlapping_session_keys": int(len(overlap)),
        "official_key_coverage_by_proposed": len(overlap) / max(len(official_rows), 1),
        "proposed_key_coverage_by_official": len(overlap) / max(len(proposed_rows), 1),
        "official_more_fragmented_than_proposed_keys": int(
            sum(official_rows[key] > proposed_rows.get(key, 0) for key in overlap)
        ),
        "official_packet_sum_overlap": float(sum(official_packets[key] for key in overlap)),
        "proposed_packet_sum_overlap": float(sum(proposed_packets[key] for key in overlap)),
    }


def build_examples(
    official_rows: Counter,
    official_packets: Counter,
    official_labels: dict[str, set[str]],
    proposed_rows: Counter,
    proposed_packets: Counter,
    proposed_labels: dict[str, set[str]],
    limit: int,
    require_proposed_overlap: bool = False,
) -> pd.DataFrame:
    records = []
    for session_key, official_count in official_rows.most_common():
        if official_count <= 1:
            continue
        if require_proposed_overlap and session_key not in proposed_rows:
            continue
        records.append(
            {
                "session_key": session_key,
                "official_rows": int(official_count),
                "official_packet_sum": float(official_packets[session_key]),
                "official_labels": labels_to_text(official_labels.get(session_key, set())),
                "proposed_flows": int(proposed_rows.get(session_key, 0)),
                "proposed_packet_sum": float(proposed_packets.get(session_key, 0)),
                "proposed_labels": labels_to_text(proposed_labels.get(session_key, set())),
            }
        )
        if len(records) >= limit:
            break
    return pd.DataFrame(records)


def filter_counter_by_transport(counter: Counter, transport: str) -> Counter:
    prefix = f"{transport}-"
    return Counter({key: value for key, value in counter.items() if str(key).startswith(prefix)})


def filter_labels_by_transport(labels_by_key: dict[str, set[str]], transport: str) -> dict[str, set[str]]:
    prefix = f"{transport}-"
    return {key: value for key, value in labels_by_key.items() if str(key).startswith(prefix)}


def build_by_transport_summary(
    dataset: str,
    official_csv: Path,
    official_rows: Counter,
    official_packets: Counter,
    official_labels: dict[str, set[str]],
    proposed_rows: Counter,
    proposed_packets: Counter,
    proposed_labels: dict[str, set[str]],
    max_official_rows: int | None,
) -> pd.DataFrame:
    records = []
    for transport in ["TCP", "UDP"]:
        row = build_summary(
            dataset,
            official_csv,
            filter_counter_by_transport(official_rows, transport),
            filter_counter_by_transport(official_packets, transport),
            filter_labels_by_transport(official_labels, transport),
            filter_counter_by_transport(proposed_rows, transport),
            filter_counter_by_transport(proposed_packets, transport),
            filter_labels_by_transport(proposed_labels, transport),
            max_official_rows,
        )
        row["transport"] = transport
        records.append(row)
    return pd.DataFrame(records)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate official flow-row fragmentation against packet-backed proposed flows."
    )
    parser.add_argument("--dataset", required=True, help="cicids2017, unsw, or cicddos2019")
    parser.add_argument("--official_csv", required=True, type=Path)
    parser.add_argument(
        "--proposed_features",
        default=config.PROPOSED_FLOW_FEATURES,
        type=Path,
    )
    parser.add_argument("--output_dir", default=config.FLOW_AUDIT_DIR, type=Path)
    parser.add_argument("--chunksize", default=250_000, type=int)
    parser.add_argument(
        "--max_official_rows",
        type=int,
        default=None,
        help="Optional row cap for very large official CSVs. Prefer pre-sampled CSVs when possible.",
    )
    parser.add_argument("--examples", default=25, type=int)
    args = parser.parse_args()

    dataset = canonical_dataset(args.dataset)
    args.output_dir.mkdir(parents=True, exist_ok=True)

    official_rows, official_packets, official_labels = aggregate_official_csv(
        args.official_csv,
        dataset,
        chunksize=args.chunksize,
        max_rows=args.max_official_rows,
    )
    proposed_rows, proposed_packets, proposed_labels = aggregate_proposed_features(
        args.proposed_features,
        dataset,
        chunksize=args.chunksize,
    )

    summary = build_summary(
        dataset,
        args.official_csv,
        official_rows,
        official_packets,
        official_labels,
        proposed_rows,
        proposed_packets,
        proposed_labels,
        args.max_official_rows,
    )
    examples = build_examples(
        official_rows,
        official_packets,
        official_labels,
        proposed_rows,
        proposed_packets,
        proposed_labels,
        args.examples,
    )
    overlap_examples = build_examples(
        official_rows,
        official_packets,
        official_labels,
        proposed_rows,
        proposed_packets,
        proposed_labels,
        args.examples,
        require_proposed_overlap=True,
    )
    by_transport = build_by_transport_summary(
        dataset,
        args.official_csv,
        official_rows,
        official_packets,
        official_labels,
        proposed_rows,
        proposed_packets,
        proposed_labels,
        args.max_official_rows,
    )

    safe_dataset = dataset.lower().replace("-", "_")
    summary_path = args.output_dir / f"{safe_dataset}_summary.csv"
    by_transport_path = args.output_dir / f"{safe_dataset}_by_transport_summary.csv"
    examples_path = args.output_dir / f"{safe_dataset}_fragmentation_examples.csv"
    overlap_examples_path = args.output_dir / f"{safe_dataset}_overlap_fragmentation_examples.csv"
    pd.DataFrame([summary]).to_csv(summary_path, index=False)
    by_transport.to_csv(by_transport_path, index=False)
    examples.to_csv(examples_path, index=False)
    overlap_examples.to_csv(overlap_examples_path, index=False)

    print("\nSummary")
    print(pd.DataFrame([summary]).to_string(index=False))
    print(f"\nWrote {summary_path}")
    print(f"Wrote {by_transport_path}")
    print(f"Wrote {examples_path}")
    print(f"Wrote {overlap_examples_path}")


if __name__ == "__main__":
    main()
