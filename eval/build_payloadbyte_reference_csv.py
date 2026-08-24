import argparse
import csv
import glob
import json
import logging
import os
import subprocess
from collections import Counter

import numpy as np
import pandas as pd
from tqdm import tqdm


logger = logging.getLogger(__name__)

PAYLOAD_PREFIX = "payload_byte_"
DEFAULT_CHUNK_ROWS = 5000


def discover_input_files(inputs, recursive=False):
    files = []
    for value in inputs:
        matches = glob.glob(value)
        if not matches:
            matches = [value]

        for path in matches:
            if os.path.isdir(path):
                pattern = "**/*.csv" if recursive else "*.csv"
                files.extend(glob.glob(os.path.join(path, pattern), recursive=recursive))
            elif os.path.isfile(path):
                files.append(path)
            else:
                logger.warning("Skipping missing input: %s", path)

    return sorted(dict.fromkeys(files))


def normalize_text(value):
    if pd.isna(value):
        return ""
    return " ".join(str(value).strip().split())


def normalize_payload_hex(value):
    if pd.isna(value):
        return ""
    text = str(value).strip()
    if not text or text.lower() in {"0", "0.0", "nan", "none"}:
        return ""
    text = text.replace(" ", "").replace(":", "")
    if text.startswith("0x"):
        text = text[2:]
    if len(text) % 2:
        return ""
    return text


def resolve_column(columns, candidates, required=True):
    column_set = set(columns)
    for candidate in candidates:
        if candidate in column_set:
            return candidate
    if required:
        raise ValueError(f"Missing required column. Tried {candidates}, available={list(columns)}")
    return None


def load_protocol_mapping(input_files, chunk_rows, protocol_col):
    protocols = set()
    for path in input_files:
        for chunk in pd.read_csv(path, usecols=[protocol_col], chunksize=chunk_rows, low_memory=False):
            protocols.update(chunk[protocol_col].map(normalize_text).replace("", np.nan).dropna().unique().tolist())

    mapping = {value: index for index, value in enumerate(sorted(protocols))}
    return mapping


def write_progress(progress_file, **payload):
    if not progress_file:
        return
    os.makedirs(os.path.dirname(progress_file) or ".", exist_ok=True)
    temp_path = f"{progress_file}.tmp"
    with open(temp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    os.replace(temp_path, progress_file)


def hex_to_payload_matrix(payload_series, payload_len):
    rows = []
    keep_indices = []
    invalid_count = 0

    for index, payload_value in payload_series.items():
        payload_hex = normalize_payload_hex(payload_value)
        if not payload_hex:
            invalid_count += 1
            continue

        try:
            payload_bytes = bytes.fromhex(payload_hex)
        except ValueError:
            invalid_count += 1
            continue

        if not payload_bytes:
            invalid_count += 1
            continue

        vector = np.zeros(payload_len, dtype=np.uint8)
        truncated = payload_bytes[:payload_len]
        vector[: len(truncated)] = np.frombuffer(truncated, dtype=np.uint8)
        rows.append(vector)
        keep_indices.append(index)

    if not rows:
        return np.empty((0, payload_len), dtype=np.uint8), [], invalid_count

    return np.vstack(rows), keep_indices, invalid_count


def normalize_output_chunk(
    chunk,
    payload_len,
    dataset_name,
    source_file,
    row_offset,
    label_col,
    protocol_col,
    ttl_col,
    srcip_col=None,
    srcport_col=None,
    dstip_col=None,
    dstport_col=None,
    timestamp_col=None,
    protocol_mapping=None,
    max_rows_per_label=None,
    label_counts=None,
):
    payload_matrix, keep_indices, invalid_payloads = hex_to_payload_matrix(chunk["payload"], payload_len)
    if not keep_indices:
        return pd.DataFrame(), row_offset, invalid_payloads, 0

    kept = chunk.loc[keep_indices].copy()
    labels = kept[label_col].map(normalize_text)
    valid_label_mask = labels.astype(bool)
    kept = kept.loc[valid_label_mask].copy()
    labels = labels.loc[valid_label_mask]
    payload_matrix = payload_matrix[valid_label_mask.to_numpy()]

    if kept.empty:
        return pd.DataFrame(), row_offset, invalid_payloads, 0

    if max_rows_per_label is not None:
        if label_counts is None:
            label_counts = Counter()
        keep_mask = []
        for label in labels:
            if label_counts[label] < max_rows_per_label:
                label_counts[label] += 1
                keep_mask.append(True)
            else:
                keep_mask.append(False)
        keep_mask = np.array(keep_mask, dtype=bool)
        kept = kept.loc[keep_mask].copy()
        labels = labels.loc[keep_mask]
        payload_matrix = payload_matrix[keep_mask]

    if kept.empty:
        return pd.DataFrame(), row_offset, invalid_payloads, 0

    payload_cols = [f"{PAYLOAD_PREFIX}{index}" for index in range(1, payload_len + 1)]
    payload_df = pd.DataFrame(payload_matrix, columns=payload_cols)

    protocols = kept[protocol_col].map(normalize_text)
    if protocol_mapping is not None:
        protocol_values = protocols.map(protocol_mapping).fillna(-1).astype(np.int16).to_numpy()
    else:
        protocol_values = protocols.to_numpy()

    output = pd.DataFrame(
        {
            "dataset": dataset_name,
            "baseline_row_id": np.arange(row_offset, row_offset + len(kept), dtype=np.int64),
            "source_file": os.path.basename(source_file),
            "srcip": kept[srcip_col].astype(str).to_numpy() if srcip_col else "",
            "srcport": pd.to_numeric(kept[srcport_col], errors="coerce").fillna(-1).astype(np.int32).to_numpy()
            if srcport_col
            else -1,
            "dstip": kept[dstip_col].astype(str).to_numpy() if dstip_col else "",
            "dstport": pd.to_numeric(kept[dstport_col], errors="coerce").fillna(-1).astype(np.int32).to_numpy()
            if dstport_col
            else -1,
            "sttl": pd.to_numeric(kept[ttl_col], errors="coerce").fillna(0).astype(np.float32).to_numpy(),
            "total_len": pd.to_numeric(kept["total_len"], errors="coerce").fillna(0).astype(np.float32).to_numpy(),
            "t_delta": pd.to_numeric(kept["t_delta"], errors="coerce").fillna(0).astype(np.float32).to_numpy(),
            "protocol_m": protocol_values,
            "Timestamp": pd.to_numeric(kept[timestamp_col], errors="coerce").fillna(0).astype(np.float64).to_numpy()
            if timestamp_col
            else 0.0,
        }
    )
    output = pd.concat([output.reset_index(drop=True), payload_df], axis=1)
    output["label"] = labels.reset_index(drop=True).to_numpy()
    row_offset += len(output)
    return output, row_offset, invalid_payloads, len(output)


def convert_files(args):
    input_files = discover_input_files(args.inputs, recursive=args.recursive)
    if not input_files:
        raise SystemExit("No input CSV files found.")

    logger.info("Found %d input CSV files.", len(input_files))
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    if os.path.exists(args.output) and not args.append:
        os.remove(args.output)

    sample_df = pd.read_csv(input_files[0], nrows=0)
    label_col = args.label_col or resolve_column(sample_df.columns, ("attack_cat", "label", "Label"))
    protocol_col = args.protocol_col or resolve_column(sample_df.columns, ("protocol_m", "proto", "Protocol"))
    ttl_col = args.ttl_col or resolve_column(sample_df.columns, ("sttl", "ttl", "TTL"))
    srcip_col = resolve_column(sample_df.columns, ("srcip", "Source IP", "src_ip"), required=False)
    srcport_col = resolve_column(sample_df.columns, ("sport", "srcport", "Source Port", "src_port"), required=False)
    dstip_col = resolve_column(sample_df.columns, ("dstip", "Destination IP", "dst_ip"), required=False)
    dstport_col = resolve_column(sample_df.columns, ("dsport", "dstport", "Destination Port", "dst_port"), required=False)
    timestamp_col = resolve_column(sample_df.columns, ("stime", "Timestamp", "timestamp", "ltime"), required=False)

    logger.info(
        "Using columns: label=%s protocol=%s ttl=%s timestamp=%s",
        label_col,
        protocol_col,
        ttl_col,
        timestamp_col,
    )

    protocol_mapping = None
    if args.encode_protocol:
        logger.info("Building protocol label-encoding map...")
        protocol_mapping = load_protocol_mapping(input_files, args.chunk_rows, protocol_col)
        mapping_path = args.protocol_mapping_out or f"{os.path.splitext(args.output)[0]}_protocol_mapping.json"
        with open(mapping_path, "w", encoding="utf-8") as handle:
            json.dump(protocol_mapping, handle, indent=2, sort_keys=True)
        logger.info("Saved protocol mapping to %s", mapping_path)

    headers_written = args.append and os.path.exists(args.output)
    row_offset = args.row_offset if args.row_offset is not None else 0
    remaining_skip_rows = args.skip_input_rows or 0
    total_input_rows = args.skip_input_rows or 0
    processed_input_rows = 0
    total_written_rows = 0
    total_invalid_payloads = 0
    label_counts = Counter()

    for path in input_files:
        logger.info("Converting %s", path)
        usecols = [
            column
            for column in {
                "payload",
                "total_len",
                "t_delta",
                label_col,
                protocol_col,
                ttl_col,
                srcip_col,
                srcport_col,
                dstip_col,
                dstport_col,
                timestamp_col,
            }
            if column
        ]

        tail_process = None
        input_handle = None

        if args.input_reader == "csv":
            fieldnames = None
            if args.tail_resume and remaining_skip_rows and len(input_files) == 1:
                line_start = remaining_skip_rows + 2
                logger.info(
                    "Using tail-based resume from data row %d (file line %d); skipped rows are not parsed by pandas.",
                    remaining_skip_rows,
                    line_start,
                )
                fieldnames = pd.read_csv(path, nrows=0).columns.tolist()
                tail_process = subprocess.Popen(
                    ["tail", "-n", f"+{line_start}", path],
                    stdout=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                input_handle = tail_process.stdout
                remaining_skip_rows = 0
            else:
                input_handle = open(path, newline="", encoding="utf-8", errors="replace")

            dict_reader = csv.DictReader(input_handle, fieldnames=fieldnames)

            def iter_csv_chunks():
                nonlocal remaining_skip_rows
                rows = []
                for row in dict_reader:
                    if remaining_skip_rows:
                        remaining_skip_rows -= 1
                        continue
                    rows.append({column: row.get(column, "") for column in usecols})
                    if len(rows) >= args.chunk_rows:
                        yield pd.DataFrame(rows)
                        rows = []
                if rows:
                    yield pd.DataFrame(rows)

            reader = iter_csv_chunks()
        else:
            read_csv_kwargs = {
                "usecols": usecols,
                "chunksize": args.chunk_rows,
                "low_memory": False,
                "engine": args.csv_engine,
            }
            if args.csv_engine == "python":
                read_csv_kwargs.pop("low_memory", None)

            if args.tail_resume and remaining_skip_rows and len(input_files) == 1:
                line_start = remaining_skip_rows + 2
                logger.info(
                    "Using tail-based resume from data row %d (file line %d); skipped rows are not parsed by pandas.",
                    remaining_skip_rows,
                    line_start,
                )
                all_columns = pd.read_csv(path, nrows=0).columns.tolist()
                tail_process = subprocess.Popen(
                    ["tail", "-n", f"+{line_start}", path],
                    stdout=subprocess.PIPE,
                    text=True,
                )
                reader = pd.read_csv(
                    tail_process.stdout,
                    names=all_columns,
                    header=None,
                    **read_csv_kwargs,
                )
                remaining_skip_rows = 0
            else:
                reader = pd.read_csv(path, **read_csv_kwargs)

        if remaining_skip_rows:
            logger.info("Skipping globally until %d remaining input rows are consumed.", remaining_skip_rows)

        with tqdm(desc=os.path.basename(path), unit="chunk") as progress:
            for chunk in reader:
                if remaining_skip_rows:
                    if remaining_skip_rows >= len(chunk):
                        remaining_skip_rows -= len(chunk)
                        progress.update(1)
                        progress.set_postfix(
                            input=total_input_rows,
                            processed=processed_input_rows,
                            written=total_written_rows,
                            skip_remaining=remaining_skip_rows,
                        )
                        continue

                    chunk = chunk.iloc[remaining_skip_rows:].copy()
                    remaining_skip_rows = 0

                if args.max_input_rows is not None:
                    remaining_input_rows = args.max_input_rows - processed_input_rows
                    if remaining_input_rows <= 0:
                        logger.info("Stopping early because --max_input_rows=%d was reached.", args.max_input_rows)
                        return
                    if len(chunk) > remaining_input_rows:
                        chunk = chunk.iloc[:remaining_input_rows].copy()

                total_input_rows += len(chunk)
                processed_input_rows += len(chunk)
                output_chunk, row_offset, invalid_payloads, written_rows = normalize_output_chunk(
                    chunk,
                    payload_len=args.length,
                    dataset_name=args.dataset,
                    source_file=path,
                    row_offset=row_offset,
                    label_col=label_col,
                    protocol_col=protocol_col,
                    ttl_col=ttl_col,
                    srcip_col=srcip_col,
                    srcport_col=srcport_col,
                    dstip_col=dstip_col,
                    dstport_col=dstport_col,
                    timestamp_col=timestamp_col,
                    protocol_mapping=protocol_mapping,
                    max_rows_per_label=args.max_rows_per_label,
                    label_counts=label_counts,
                )
                total_invalid_payloads += invalid_payloads

                if not output_chunk.empty:
                    if args.max_rows:
                        remaining_rows = args.max_rows - total_written_rows
                        if remaining_rows <= 0:
                            logger.info("Stopping early because --max_rows=%d was reached.", args.max_rows)
                            return
                        output_chunk = output_chunk.iloc[:remaining_rows].copy()
                        written_rows = len(output_chunk)
                        if written_rows:
                            row_offset = int(output_chunk["baseline_row_id"].iloc[-1]) + 1

                    output_chunk.to_csv(
                        args.output,
                        mode="a" if headers_written else "w",
                        header=not headers_written,
                        index=False,
                    )
                    headers_written = True
                    total_written_rows += written_rows

                progress.update(1)
                progress.set_postfix(
                    input=total_input_rows,
                    processed=processed_input_rows,
                    written=total_written_rows,
                    invalid_payload=total_invalid_payloads,
                )
                write_progress(
                    args.progress_file,
                    input_rows_seen=total_input_rows,
                    processed_input_rows=processed_input_rows,
                    next_row_offset=row_offset,
                    written_rows_this_run=total_written_rows,
                    invalid_payloads_this_run=total_invalid_payloads,
                    output=args.output,
                )

                if args.max_rows and total_written_rows >= args.max_rows:
                    logger.info("Stopping early because --max_rows=%d was reached.", args.max_rows)
                    if tail_process:
                        tail_process.terminate()
                    return
                if args.max_input_rows is not None and processed_input_rows >= args.max_input_rows:
                    logger.info("Stopping early because --max_input_rows=%d was reached.", args.max_input_rows)
                    if tail_process:
                        tail_process.terminate()
                    return

        if tail_process:
            if tail_process.stdout:
                tail_process.stdout.close()
            tail_process.wait()
        if input_handle and not input_handle.closed:
            input_handle.close()

    logger.info(
        "Finished. input_rows_seen=%d processed_input_rows=%d written_rows=%d invalid_or_empty_payload=%d output=%s",
        total_input_rows,
        processed_input_rows,
        total_written_rows,
        total_invalid_payloads,
        args.output,
    )
    write_progress(
        args.progress_file,
        input_rows_seen=total_input_rows,
        processed_input_rows=processed_input_rows,
        next_row_offset=row_offset,
        written_rows_this_run=total_written_rows,
        invalid_payloads_this_run=total_invalid_payloads,
        output=args.output,
        finished=True,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Regenerate Payload-Byte-style 1500-byte CSVs from labeled packet CSV intermediates."
    )
    parser.add_argument("inputs", nargs="+", help="Input labeled packet CSV files, directories, or globs.")
    parser.add_argument("--output", required=True, help="Output Payload-Byte-style CSV path.")
    parser.add_argument("--dataset", required=True, help="Dataset name to write into the output metadata column.")
    parser.add_argument("--length", type=int, default=1500, help="Payload byte width.")
    parser.add_argument("--chunk_rows", type=int, default=DEFAULT_CHUNK_ROWS, help="Rows per streaming chunk.")
    parser.add_argument("--recursive", action="store_true", help="Recursively discover CSVs inside input directories.")
    parser.add_argument("--append", action="store_true", help="Append to an existing output CSV.")
    parser.add_argument("--encode_protocol", action="store_true", help="Label-encode protocol_m like the Payload-Byte notebook.")
    parser.add_argument("--protocol_mapping_out", help="Optional JSON path for the protocol encoding map.")
    parser.add_argument("--label_col", help="Override label column name.")
    parser.add_argument("--protocol_col", help="Override protocol column name.")
    parser.add_argument("--ttl_col", help="Override TTL column name.")
    parser.add_argument("--max_rows", type=int, help="Optional total output row cap for smoke tests.")
    parser.add_argument("--max_input_rows", type=int, help="Optional cap on input rows processed in this run.")
    parser.add_argument("--skip_input_rows", type=int, default=0, help="Skip this many input data rows before processing.")
    parser.add_argument("--row_offset", type=int, help="Starting baseline_row_id for resumed or sharded output.")
    parser.add_argument("--progress_file", help="Optional JSON progress file for resumable long conversions.")
    parser.add_argument(
        "--csv_engine",
        choices=("c", "python"),
        default="c",
        help="CSV parser engine. Use python if the pandas C parser segfaults on large resume streams.",
    )
    parser.add_argument(
        "--input_reader",
        choices=("pandas", "csv"),
        default="pandas",
        help="Input CSV reader. Use csv to avoid pandas parser segfaults on very large resume streams.",
    )
    parser.add_argument(
        "--tail_resume",
        action="store_true",
        help="For one large input file, resume with Unix tail so pandas does not parse skipped rows.",
    )
    parser.add_argument("--max_rows_per_label", type=int, help="Optional deterministic first-N cap per label.")
    parser.add_argument("--log_file", help="Optional log file path.")
    args = parser.parse_args()

    handlers = [logging.StreamHandler()]
    if args.log_file:
        os.makedirs(os.path.dirname(args.log_file) or ".", exist_ok=True)
        handlers.append(logging.FileHandler(args.log_file, mode="w"))
    logging.basicConfig(level=logging.INFO, format="%(message)s", handlers=handlers, force=True)

    convert_files(args)


if __name__ == "__main__":
    main()
