"""Concatenate the per-dataset flow-construction audit summaries.

``validate_flow_construction.py`` writes one summary pair per dataset. This
script stacks them into the two tables cited in the paper:

    combined_summary.csv               overall per-dataset audit figures
    combined_by_transport_summary.csv  the same figures split by TCP and UDP
"""

import argparse
import os
import sys
from pathlib import Path

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config

DATASET_PREFIXES = ["cicids2017", "unsw_nb15", "cicddos2019"]


def combine(out_dir: Path, suffix: str, output_name: str):
    paths = [out_dir / f"{prefix}{suffix}" for prefix in DATASET_PREFIXES]
    present = [p for p in paths if p.exists()]
    missing = [p.name for p in paths if not p.exists()]
    if missing:
        print(f"  [!] skipping missing: {', '.join(missing)}")
    if not present:
        print(f"  [!] nothing to combine for {output_name}")
        return
    combined = pd.concat([pd.read_csv(p) for p in present], ignore_index=True)
    combined.to_csv(out_dir / output_name, index=False)
    print(f"  wrote {out_dir / output_name} ({len(combined)} rows)")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output_dir", type=Path, default=config.FLOW_AUDIT_DIR)
    args = parser.parse_args()

    combine(args.output_dir, "_summary.csv", "combined_summary.csv")
    combine(args.output_dir, "_by_transport_summary.csv", "combined_by_transport_summary.csv")


if __name__ == "__main__":
    main()
