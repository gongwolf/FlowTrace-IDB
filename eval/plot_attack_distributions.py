"""Plot attack-label distributions for SQLite and PKL statistics.

This script reads the CSV files produced by ``collect_proposed_dataset_stats.py``
and writes paper-ready PDF/SVG/PNG output with matplotlib.
"""

import argparse
import os
import sys
from pathlib import Path
import textwrap

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


DATASET_ORDER = ["CICIDS2017", "UNSW-NB15", "CICDDoS2019"]
DATASET_COLORS = {
    "CICIDS2017": "#2f6f9f",
    "UNSW-NB15": "#d9822b",
    "CICDDoS2019": "#3f8f5f",
}


def require_matplotlib():
    try:
        import matplotlib.pyplot as plt
    except ImportError as exc:
        raise SystemExit(
            "matplotlib is required for PDF/PNG/SVG plotting. Install it in your environment, "
            "for example: pip install matplotlib"
        ) from exc
    return plt


def prepare_distribution(df, value_col, top_n=0):
    rows = []
    for dataset in DATASET_ORDER:
        part = df[df["dataset"] == dataset].copy()
        if part.empty:
            continue
        part[value_col] = pd.to_numeric(part[value_col], errors="coerce").fillna(0)
        total = part[value_col].sum()
        part = part.sort_values(value_col, ascending=False)
        if top_n and top_n > 0 and top_n < len(part):
            top = part.head(top_n).copy()
            other_value = part.iloc[top_n:][value_col].sum()
        else:
            top = part.copy()
            other_value = 0

        for _, row in top.iterrows():
            rows.append(
                {
                    "dataset": dataset,
                    "label": row["label"],
                    "value": row[value_col],
                    "percent": 100.0 * row[value_col] / total if total else 0.0,
                }
            )
        if other_value > 0:
            rows.append(
                {
                    "dataset": dataset,
                    "label": f"other {max(len(part) - top_n, 0)} labels",
                    "value": other_value,
                    "percent": 100.0 * other_value / total if total else 0.0,
                }
            )
    return pd.DataFrame(rows)


def plot_dataset(plt, part, title, output_path, log_scale=False):
    part = part.sort_values("percent", ascending=True).reset_index(drop=True)
    height = max(3.2, 0.34 * len(part) + 1.1)
    fig, ax = plt.subplots(figsize=(7.2, height))
    bars = ax.barh(part["label"], part["percent"], color="#2f6f9f", edgecolor="#1f2933", linewidth=0.35)
    ax.set_xlabel("Flow percentage (%)")
    ax.set_title(title)
    ax.grid(axis="x", linestyle=":", linewidth=0.6, alpha=0.65)
    ax.set_axisbelow(True)
    if log_scale:
        ax.set_xscale("log")
        ax.set_xlabel("Flow percentage (%) log scale")
    else:
        ax.set_xlim(0, max(100, part["percent"].max() * 1.08))

    for bar, pct, value in zip(bars, part["percent"], part["value"]):
        label = f"{pct:.2f}%"
        if log_scale:
            x = pct * 1.08 if pct > 0 else 0.01
            ax.text(x, bar.get_y() + bar.get_height() / 2, label, va="center", fontsize=7)
        else:
            x = bar.get_width()
            ax.text(min(x + 0.7, 99.5), bar.get_y() + bar.get_height() / 2, label, va="center", fontsize=7)

    fig.tight_layout()
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)


def plot_source(plt, df, source_name, output_dir, output_format, log_scale=False):
    written = []
    for dataset in DATASET_ORDER:
        part = df[df["dataset"] == dataset].copy()
        if part.empty:
            continue
        safe_dataset = dataset.lower().replace("-", "_")
        suffix = "_log" if log_scale else ""
        output_path = output_dir / f"{source_name}_{safe_dataset}_attack_distribution{suffix}.{output_format}"
        title = f"{source_name.upper()} attack-label distribution: {dataset}"
        plot_dataset(plt, part, title, output_path, log_scale=log_scale)
        written.append(output_path)
    return written


def combined_distribution(df):
    rows = []
    for dataset in DATASET_ORDER:
        part = df[df["dataset"] == dataset].copy()
        if part.empty:
            continue
        part = part.sort_values("value", ascending=False)
        rows.extend(part.to_dict("records"))
    return pd.DataFrame(rows)


def format_attack_tick(label, width=13):
    """Shorten long attack labels for a dense paper figure."""
    text = str(label).strip()
    text = text.replace("_", " ")
    text = text.replace("web attack - ", "web ")
    text = text.replace("dos ", "DoS ")
    text = text.replace("ddos", "DDoS")
    wrapped = textwrap.wrap(text, width=width, break_long_words=False, break_on_hyphens=True)
    return "\n".join(wrapped) if wrapped else text


def plot_combined_flow_counts(plt, df, title, output_path, log_y=True):
    df = combined_distribution(df)
    if df.empty:
        return

    labels = [format_attack_tick(row.label) for row in df.itertuples()]
    colors = [DATASET_COLORS.get(row.dataset, "#666666") for row in df.itertuples()]
    x = list(range(len(df)))
    values = df["value"].astype(float).tolist()

    width = max(13.5, 0.30 * len(df))
    fig, ax = plt.subplots(figsize=(width, 6.4))
    ax.bar(x, values, color=colors, edgecolor="#1f2933", linewidth=0.55)
    ax.set_xlim(-0.8, len(df) - 0.2)
    ax.set_title(title, fontsize=18, fontweight="bold", pad=28)
    ax.set_ylabel("Number of Flows", fontsize=16, fontweight="bold")
    # ax.set_xlabel("Attack Label", fontsize=16, fontweight="bold", labelpad=12)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=65, ha="right", fontsize=11, fontweight="bold")
    ax.tick_params(axis="y", labelsize=12, width=1.2)
    for tick in ax.get_yticklabels():
        tick.set_fontweight("bold")
    ax.grid(axis="y", linestyle=":", linewidth=0.6, alpha=0.65)
    ax.set_axisbelow(True)

    if log_y:
        ax.set_yscale("log")
        ax.set_ylabel("Number of Flows (log scale)", fontsize=16, fontweight="bold")

    # Add vertical separators between source datasets.
    boundaries = []
    cursor = 0
    for dataset in DATASET_ORDER:
        count = int((df["dataset"] == dataset).sum())
        if count:
            start = cursor
            cursor += count
            midpoint = start + (count - 1) / 2
            ax.text(
                midpoint,
                0.955,
                dataset,
                transform=ax.get_xaxis_transform(),
                ha="center",
                va="top",
                fontsize=14,
                fontweight="bold",
                color=DATASET_COLORS.get(dataset, "#333333"),
                bbox={
                    "boxstyle": "round,pad=0.18",
                    "facecolor": "white",
                    "edgecolor": "none",
                    "alpha": 0.86,
                },
                clip_on=True,
            )
            boundaries.append(cursor - 0.5)
    for boundary in boundaries[:-1]:
        ax.axvline(boundary, color="#4b5563", linewidth=1.1, linestyle="--", alpha=0.8)

    fig.tight_layout(rect=(0, 0, 1, 0.93))
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Plot attack-label distributions from SQLite and PKL stats.")
    parser.add_argument("--sqlite_csv", default=str(config.STATS_DIR / "sqlite_flow_label_counts.csv"))
    parser.add_argument("--pkl_csv", default=str(config.STATS_DIR / "pkl_dataset_label_summary.csv"))
    parser.add_argument("--output_dir", default=str(config.FIGURES_DIR))
    parser.add_argument("--format", default="pdf", choices=["pdf", "png", "svg"])
    parser.add_argument("--top_n", type=int, default=0, help="Use 0 for all labels; otherwise top-N plus other.")
    parser.add_argument("--log_scale", action="store_true", help="Also generate log-scale x-axis plots.")
    parser.add_argument(
        "--combined_only",
        action="store_true",
        help="Write exactly two combined figures: one SQLite and one PKL.",
    )
    parser.add_argument("--linear_y", action="store_true", help="Use a linear y-axis for combined figures.")
    args = parser.parse_args()

    plt = require_matplotlib()
    plt.rcParams.update(
        {
            "font.size": 11,
            "font.weight": "bold",
            "axes.titlesize": 18,
            "axes.titleweight": "bold",
            "axes.labelsize": 16,
            "axes.labelweight": "bold",
            "xtick.labelsize": 11,
            "ytick.labelsize": 12,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    sqlite = pd.read_csv(args.sqlite_csv)
    pkl = pd.read_csv(args.pkl_csv)

    sqlite_dist = prepare_distribution(sqlite, "flow_rows", top_n=args.top_n)
    pkl_dist = prepare_distribution(pkl, "flows", top_n=args.top_n)
    sqlite_dist.to_csv(output_dir / "sqlite_attack_distribution_plotted.csv", index=False)
    pkl_dist.to_csv(output_dir / "pkl_attack_distribution_plotted.csv", index=False)

    written = []
    sqlite_combined = output_dir / f"sqlite_attack_flow_counts.{args.format}"
    pkl_combined = output_dir / f"pkl_attack_flow_counts.{args.format}"
    plot_combined_flow_counts(
        plt,
        sqlite_dist,
        "SQLite flow-ID attack distribution",
        sqlite_combined,
        log_y=not args.linear_y,
    )
    plot_combined_flow_counts(
        plt,
        pkl_dist,
        "",
        pkl_combined,
        log_y=not args.linear_y,
    )
    written.extend([sqlite_combined, pkl_combined])

    if not args.combined_only:
        written.extend(plot_source(plt, sqlite_dist, "sqlite", output_dir, args.format, log_scale=False))
        written.extend(plot_source(plt, pkl_dist, "pkl", output_dir, args.format, log_scale=False))
        if args.log_scale:
            written.extend(plot_source(plt, sqlite_dist, "sqlite", output_dir, args.format, log_scale=True))
            written.extend(plot_source(plt, pkl_dist, "pkl", output_dir, args.format, log_scale=True))

    print("Wrote:")
    for path in written:
        print(path)


if __name__ == "__main__":
    main()
