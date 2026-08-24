"""Build the label-capped public CICDDoS2019 flow baseline CSV.

The full public CICDDoS2019 flow release is too large to load in memory for the
classical-model baseline, so it is streamed in chunks and capped per attack
label. This is a *label-aware* cap, not a global random sample: labels below the
cap are kept in full, so minority attack classes keep their coverage while the
largest DDoS classes are reduced.

Default output: ``<OUTPUT_ROOT>/baselines/cicddos2019_baseline_sampled.csv``
"""

import argparse
import os
import sys

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--source",
        default=str(config.CICDDOS2019.public_flow_csv),
        help="Combined public CICDDoS2019 flow CSV.",
    )
    parser.add_argument("--output", default=str(config.CICDDOS2019_SAMPLED_BASELINE))
    parser.add_argument("--chunk_rows", type=int, default=250_000)
    parser.add_argument(
        "--per_label_cap",
        type=int,
        default=150_000,
        help="Maximum rows kept per attack label.",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    buckets = {}

    reader = pd.read_csv(args.source, chunksize=args.chunk_rows, low_memory=False)
    for chunk_idx, chunk in enumerate(reader, start=1):
        chunk.columns = [" ".join(str(c).split()).strip() for c in chunk.columns]
        chunk["Label"] = chunk["Label"].astype(str).str.strip().str.lower()

        for label, part in chunk.groupby("Label"):
            current = buckets.get(label)
            combined = part if current is None else pd.concat([current, part], ignore_index=True)
            if len(combined) > args.per_label_cap:
                combined = combined.sample(n=args.per_label_cap, random_state=args.seed)
            buckets[label] = combined

        total = sum(len(v) for v in buckets.values())
        print(f"chunk={chunk_idx} sampled_rows={total}")

    out = pd.concat(buckets.values(), ignore_index=True)
    out.to_csv(args.output, index=False)

    print(out.shape)
    print(out["Label"].value_counts())
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
