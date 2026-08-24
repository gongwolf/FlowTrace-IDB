import argparse
import os
import re
import sys
from collections import Counter

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


LABEL_TO_INTENT = {
    "benign": "benign_generic",
    "normal": "benign_generic",
    "ddos": "ddos_http_flood",
    "webddos": "ddos_http_flood",
    "ddos_http_flood": "ddos_http_flood",
    "dos hulk": "dos_hulk",
    "dos goldeneye": "dos_goldeneye",
    "dos slowloris": "dos_slowloris",
    "dos slowhttptest": "dos_slowhttptest",
    "portscan": "portscan",
    "port scan": "portscan",
    "web attack - brute force": "web_bruteforce",
    "web attack - xss": "web_xss",
    "web attack - sql injection": "web_sql_injection",
    "ssh-patator": "ssh_patator",
    "ftp-patator": "ftp_patator",
    "bot": "bot",
    "infiltration": "infiltration",
    "heartbleed": "heartbleed",
    "syn": "ddos_syn_flood",
    "udp": "ddos_udp_flood",
    "udplag": "ddos_udp_lag",
    "udp-lag": "ddos_udp_lag",
    "tftp": "ddos_tftp_reflection",
    "mssql": "ddos_mssql_reflection",
    "ldap": "ddos_ldap_reflection",
    "netbios": "ddos_netbios_reflection",
    "portmap": "ddos_portmap_reflection",
    "drdos_dns": "ddos_dns_reflection",
    "drdos_ldap": "ddos_ldap_reflection",
    "drdos_mssql": "ddos_mssql_reflection",
    "drdos_netbios": "ddos_netbios_reflection",
    "drdos_ntp": "ddos_ntp_reflection",
    "drdos_snmp": "ddos_snmp_reflection",
    "drdos_ssdp": "ddos_ssdp_reflection",
    "drdos_udp": "ddos_udp_reflection",
    "fuzzers": "attack_fuzzers",
    "analysis": "attack_analysis",
    "backdoor": "attack_backdoor",
    "backdoors": "attack_backdoor",
    "dos": "dos_generic",
    "exploits": "attack_exploits",
    "generic": "attack_generic",
    "reconnaissance": "reconnaissance",
    "reconnaissance ": "reconnaissance",
    "shellcode": "attack_shellcode",
    "worms": "attack_worms",
}


DEFAULT_PUBLIC_SOURCES = [
    (str(config.CICIDS2017.public_flow_csv), "CICIDS2017"),
    (str(config.UNSW_NB15.public_flow_csv), "UNSW-NB15"),
    (str(config.CICDDOS2019_SAMPLED_BASELINE), "CICDDoS2019"),
]


def normalize_text(value):
    text = str(value).strip().lower()
    text = text.replace("–", "-").replace("—", "-")
    return re.sub(r"\s+", " ", text)


def normalize_label(value):
    text = normalize_text(value)
    return LABEL_TO_INTENT.get(text, text)


def normalize_columns(columns):
    return [re.sub(r"\s+", " ", str(column)).strip() for column in columns]


def choose_label_column(columns):
    if "Label" in columns:
        return "Label"
    if "attack_cat" in columns:
        return "attack_cat"
    if "label" in columns:
        return "label"
    raise ValueError(f"No label column found in columns: {columns}")


def load_target_labels(proposed_path, chunk_rows):
    target = {}
    for chunk in pd.read_csv(
        proposed_path,
        usecols=["dataset", "Label"],
        chunksize=chunk_rows,
        low_memory=False,
    ):
        chunk["dataset"] = chunk["dataset"].astype(str)
        labels = chunk["Label"].map(normalize_label)
        for dataset, label in zip(chunk["dataset"], labels):
            target.setdefault(dataset, set()).add(label)
    return target


def parse_source_specs(source_specs):
    if not source_specs:
        return DEFAULT_PUBLIC_SOURCES

    parsed = []
    for spec in source_specs:
        if "=" not in spec:
            raise ValueError("Source specs must use DATASET=/path/to/file.csv")
        dataset, path = spec.split("=", 1)
        parsed.append((path, dataset))
    return parsed


def append_unique(columns, value):
    if value not in columns:
        columns.append(value)


def read_normalized_header(path):
    header = pd.read_csv(path, nrows=0, low_memory=False)
    return normalize_columns(header.columns)


def build_output_columns(sources):
    columns = ["dataset"]
    for path, _dataset in sources:
        for column in read_normalized_header(path):
            if column in {"dataset", "baseline_row_id"}:
                continue
            append_unique(columns, column)
    append_unique(columns, "Label")
    append_unique(columns, "baseline_row_id")
    return columns


def write_summary(summary_path, kept_counts, dropped_counts, target_labels):
    if not summary_path:
        return

    rows = []
    for dataset in sorted(target_labels):
        observed_labels = set()
        observed_labels.update(label for ds, label in kept_counts if ds == dataset)
        observed_labels.update(label for ds, label in dropped_counts if ds == dataset)
        observed_labels.update(target_labels[dataset])
        for label in sorted(observed_labels):
            rows.append(
                {
                    "dataset": dataset,
                    "label": label,
                    "target_label": label in target_labels[dataset],
                    "kept_rows": kept_counts.get((dataset, label), 0),
                    "dropped_rows": dropped_counts.get((dataset, label), 0),
                }
            )

    os.makedirs(os.path.dirname(summary_path) or ".", exist_ok=True)
    pd.DataFrame(rows).to_csv(summary_path, index=False)


def main():
    parser = argparse.ArgumentParser(
        description="Build public flow baselines filtered to the proposed benchmark's attack-label set."
    )
    parser.add_argument(
        "--proposed",
        default=str(config.PROPOSED_FLOW_FEATURES),
        help="Proposed flow-feature CSV containing dataset and Label columns.",
    )
    parser.add_argument("--output", required=True, help="Output label-matched public flow CSV.")
    parser.add_argument(
        "--source",
        action="append",
        help="Optional source spec as DATASET=/path/to/file.csv. Can be repeated.",
    )
    parser.add_argument("--chunk_rows", type=int, default=200000)
    parser.add_argument(
        "--max_rows_per_dataset",
        type=int,
        help="Optional cap for quick/debug runs. Omit for the full label-matched baseline.",
    )
    parser.add_argument("--summary_csv", help="Optional label coverage summary CSV.")
    args = parser.parse_args()

    target_labels = load_target_labels(args.proposed, args.chunk_rows)
    sources = parse_source_specs(args.source)
    output_columns = build_output_columns(sources)
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    if os.path.exists(args.output):
        os.remove(args.output)

    kept_counts = Counter()
    dropped_counts = Counter()
    first = True
    next_row_id = 0
    kept_rows_by_dataset = Counter()

    for path, dataset in sources:
        allowed_labels = target_labels.get(dataset)
        if not allowed_labels:
            raise ValueError(f"No proposed labels found for dataset {dataset}")

        print(f"\nProcessing {dataset}: {path}")
        print(f"Allowed labels: {sorted(allowed_labels)}")

        for chunk_idx, chunk in enumerate(pd.read_csv(path, chunksize=args.chunk_rows, low_memory=False), start=1):
            chunk.columns = normalize_columns(chunk.columns)
            label_col = choose_label_column(chunk.columns)
            normalized_labels = chunk[label_col].map(normalize_label)
            keep_mask = normalized_labels.isin(allowed_labels)

            for label, count in normalized_labels[keep_mask].value_counts().items():
                kept_counts[(dataset, label)] += int(count)
            for label, count in normalized_labels[~keep_mask].value_counts().items():
                dropped_counts[(dataset, label)] += int(count)

            out = chunk.loc[keep_mask].copy()
            if out.empty:
                continue

            if args.max_rows_per_dataset is not None:
                remaining = args.max_rows_per_dataset - kept_rows_by_dataset[dataset]
                if remaining <= 0:
                    break
                out = out.head(remaining).copy()
                normalized_kept_labels = normalized_labels.loc[out.index]
            else:
                normalized_kept_labels = normalized_labels.loc[keep_mask]

            if "dataset" in out.columns:
                out["dataset"] = dataset
            else:
                out.insert(0, "dataset", dataset)

            out["Label"] = normalized_kept_labels.to_numpy()
            out["baseline_row_id"] = range(next_row_id, next_row_id + len(out))
            next_row_id += len(out)
            kept_rows_by_dataset[dataset] += len(out)

            out = out.reindex(columns=output_columns)
            out.to_csv(args.output, mode="w" if first else "a", header=first, index=False)
            first = False

            print(f"{dataset} chunk={chunk_idx} kept_total={next_row_id}")

    write_summary(args.summary_csv, kept_counts, dropped_counts, target_labels)
    print(f"\nWrote {args.output}")
    if args.summary_csv:
        print(f"Wrote {args.summary_csv}")


if __name__ == "__main__":
    main()
