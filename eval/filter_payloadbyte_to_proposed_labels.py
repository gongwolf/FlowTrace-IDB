import argparse
import os
import sys
from collections import Counter

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


LABEL_ALIASES = {
    "web attack - bruteforce": "web attack - brute force",
    "web attack - brute force": "web attack - brute force",
    "web attack - sql injection": "web attack - sql injection",
    "web attack - xss": "web attack - xss",
    "port scan": "portscan",
    "dos slowhttpstest": "dos slowhttptest",
    "udp lag": "udp-lag",
}


def normalize_text(value):
    text = str(value).strip().lower()
    text = text.replace("–", "-").replace("—", "-")
    return " ".join(text.split())


def normalize_label(value):
    label = normalize_text(value)
    return LABEL_ALIASES.get(label, label)


def normalize_dataset_name(value):
    dataset = normalize_text(value)
    if dataset in {"cicids2017", "cicids-2017"}:
        return "CICIDS2017"
    if dataset in {"unsw", "unsw-nb15", "unsw_nb15"}:
        return "UNSW-NB15"
    if dataset in {"cicddos2019", "cicddos-2019"}:
        return "CICDDoS2019"
    return str(value)


def choose_label_column(columns):
    if "label" in columns:
        return "label"
    if "Label" in columns:
        return "Label"
    if "attack_cat" in columns:
        return "attack_cat"
    raise ValueError(f"No label column found. Available columns: {list(columns)}")


def load_anchor_labels(path, dataset, chunk_rows):
    header = pd.read_csv(path, nrows=0)
    label_col = choose_label_column(header.columns)
    usecols = ["dataset", label_col] if "dataset" in header.columns else [label_col]

    labels = set()
    for chunk in pd.read_csv(path, usecols=usecols, chunksize=chunk_rows, low_memory=False):
        if "dataset" in chunk.columns:
            normalized_datasets = chunk["dataset"].map(normalize_dataset_name)
            chunk = chunk[normalized_datasets == dataset]
        labels.update(chunk[label_col].map(normalize_label).dropna().unique().tolist())
    return labels


def write_summary(path, anchor_labels, kept_counts, dropped_counts):
    if not path:
        return

    labels = set(anchor_labels)
    labels.update(kept_counts)
    labels.update(dropped_counts)
    rows = [
        {
            "label": label,
            "anchor_label": label in anchor_labels,
            "kept_rows": kept_counts.get(label, 0),
            "dropped_rows": dropped_counts.get(label, 0),
        }
        for label in sorted(labels)
    ]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)


def main():
    parser = argparse.ArgumentParser(
        description="Filter a Payload-Byte-style CSV to the label set present in the proposed benchmark."
    )
    parser.add_argument("--input", required=True, help="Payload-Byte-style CSV to filter.")
    parser.add_argument("--output", required=True, help="Filtered output CSV.")
    parser.add_argument("--dataset", required=True, choices=("CICIDS2017", "UNSW-NB15", "CICDDoS2019"))
    parser.add_argument(
        "--proposed",
        default=str(config.PROPOSED_FLOW_FEATURES),
        help="Proposed benchmark CSV used as the label anchor.",
    )
    parser.add_argument("--chunk_rows", type=int, default=20000)
    parser.add_argument("--summary_csv", help="Optional label coverage summary.")
    args = parser.parse_args()

    anchor_labels = load_anchor_labels(args.proposed, args.dataset, args.chunk_rows)
    if not anchor_labels:
        raise ValueError(f"No anchor labels found for {args.dataset} in {args.proposed}")

    header = pd.read_csv(args.input, nrows=0)
    label_col = choose_label_column(header.columns)

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    if os.path.exists(args.output):
        os.remove(args.output)

    kept_counts = Counter()
    dropped_counts = Counter()
    first = True
    written = 0
    seen = 0

    print(f"Anchor labels for {args.dataset}: {sorted(anchor_labels)}")
    for chunk_idx, chunk in enumerate(pd.read_csv(args.input, chunksize=args.chunk_rows, low_memory=False), start=1):
        seen += len(chunk)
        normalized_labels = chunk[label_col].map(normalize_label)
        keep_mask = normalized_labels.isin(anchor_labels)

        for label, count in normalized_labels[keep_mask].value_counts().items():
            kept_counts[label] += int(count)
        for label, count in normalized_labels[~keep_mask].value_counts().items():
            dropped_counts[label] += int(count)

        out = chunk.loc[keep_mask].copy()
        if out.empty:
            continue

        out[label_col] = normalized_labels.loc[keep_mask].to_numpy()
        if "dataset" in out.columns:
            out["dataset"] = args.dataset

        out.to_csv(args.output, mode="w" if first else "a", header=first, index=False)
        first = False
        written += len(out)
        print(f"chunk={chunk_idx} seen={seen} written={written}")

    write_summary(args.summary_csv, anchor_labels, kept_counts, dropped_counts)
    print(f"Finished. seen={seen} written={written} output={args.output}")
    if args.summary_csv:
        print(f"Wrote summary={args.summary_csv}")


if __name__ == "__main__":
    main()
