import hashlib
import os
from typing import Any

import pandas as pd


def detect_dataset_name(file_path: str) -> str:
    file_path_lower = str(file_path).lower()
    if "cicids2017" in file_path_lower:
        return "CICIDS2017"
    if "cicddos2019" in file_path_lower:
        return "CICDDoS2019"
    if "unsw" in file_path_lower:
        return "UNSW-NB15"
    return "unknown"


def normalize_dataset_name(value: Any) -> str:
    dataset = str(value).strip().lower()
    if dataset in {"cicids2017", "cicids-2017"}:
        return "CICIDS2017"
    if dataset in {"cicddos2019", "cicddos-2019"}:
        return "CICDDoS2019"
    if dataset in {"unsw", "unsw-nb15", "unsw_nb15"}:
        return "UNSW-NB15"
    return "unknown"


def normalize_transport(value: Any) -> str:
    text = str(value).strip().lower()
    if text in {"tcp", "6", "6.0"}:
        return "TCP"
    if text in {"udp", "17", "17.0"}:
        return "UDP"
    if text in {"icmp", "1", "1.0"}:
        return "ICMP"
    if text == "arp":
        return "ARP"
    return text.upper() if text else "UNKNOWN"


def _first_non_null(series: pd.Series, default: Any = "") -> Any:
    if series is None:
        return default
    cleaned = series.dropna()
    if cleaned.empty:
        return default
    return cleaned.iloc[0]


def _coerce_port(value: Any) -> int:
    try:
        if pd.isna(value):
            return 0
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def infer_transport(flow_df: pd.DataFrame) -> str:
    for column_name in ("transport", "Protocol"):
        if column_name in flow_df.columns:
            value = _first_non_null(flow_df[column_name], default="")
            normalized = normalize_transport(value)
            if normalized != "UNKNOWN":
                return normalized

    if "IP Proto" in flow_df.columns:
        value = _first_non_null(flow_df["IP Proto"], default="")
        return normalize_transport(value)

    return "UNKNOWN"


def get_time_bounds(flow_df: pd.DataFrame) -> tuple[float, float]:
    if "Timestamp_float" in flow_df.columns:
        timestamps = pd.to_numeric(flow_df["Timestamp_float"], errors="coerce").dropna()
        if not timestamps.empty:
            return float(timestamps.min()), float(timestamps.max())

    if "Timestamp" in flow_df.columns:
        timestamps = pd.to_datetime(flow_df["Timestamp"], errors="coerce").dropna()
        if not timestamps.empty:
            timestamps_s = timestamps.astype("int64") / 1e9
            return float(timestamps_s.min()), float(timestamps_s.max())

    return 0.0, 0.0


def build_session_key(flow_df: pd.DataFrame, transport: str | None = None) -> str:
    protocol = transport or infer_transport(flow_df)

    if "Source IP" not in flow_df.columns or "Destination IP" not in flow_df.columns:
        return f"{protocol}-unknown"

    src_ip = str(_first_non_null(flow_df["Source IP"], default="0.0.0.0"))
    dst_ip = str(_first_non_null(flow_df["Destination IP"], default="0.0.0.0"))

    if protocol in {"TCP", "UDP"}:
        src_port = _coerce_port(_first_non_null(flow_df.get("Source Port"), default=0))
        dst_port = _coerce_port(_first_non_null(flow_df.get("Destination Port"), default=0))
        endpoint_a = (src_ip, src_port, dst_ip, dst_port)
        endpoint_b = (dst_ip, dst_port, src_ip, src_port)
        chosen = min(endpoint_a, endpoint_b)
        return f"{protocol}-{chosen[0]}:{chosen[1]}-{chosen[2]}:{chosen[3]}"

    endpoint_a = (src_ip, dst_ip)
    endpoint_b = (dst_ip, src_ip)
    chosen = min(endpoint_a, endpoint_b)
    return f"{protocol}-{chosen[0]}-{chosen[1]}"


def build_flow_uid(
    source_file: str,
    session_key: str,
    flow_start_ts: float,
    flow_end_ts: float,
    packet_count: int,
) -> str:
    raw = "|".join(
        [
            source_file,
            session_key,
            f"{flow_start_ts:.6f}",
            f"{flow_end_ts:.6f}",
            str(packet_count),
        ]
    )
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    return f"flow-{digest}"


def build_flow_metadata(file_path: str, flow_df: pd.DataFrame) -> dict[str, Any]:
    source_file = os.path.basename(file_path)
    dataset = detect_dataset_name(file_path)
    transport = infer_transport(flow_df)
    session_key = build_session_key(flow_df, transport=transport)
    flow_start_ts, flow_end_ts = get_time_bounds(flow_df)
    packet_count = int(len(flow_df))
    capture_date = ""
    if flow_start_ts > 0:
        capture_date = pd.to_datetime(flow_start_ts, unit="s", utc=True).strftime("%Y-%m-%d")

    return {
        "dataset": dataset,
        "source_file": source_file,
        "capture_date": capture_date,
        "transport": transport,
        "session_key": session_key,
        "flow_start_ts": flow_start_ts,
        "flow_end_ts": flow_end_ts,
        "packet_count": packet_count,
        "flow_uid": build_flow_uid(
            source_file=source_file,
            session_key=session_key,
            flow_start_ts=flow_start_ts,
            flow_end_ts=flow_end_ts,
            packet_count=packet_count,
        ),
    }
