"""Build Overleaf-ready attack distribution bar charts from stats CSVs.

The script reads the SQLite construction-stage label counts and the final
packet-backed PKL label summary, then writes compact pgfplots figures that show
the top labels plus an "other" bucket for each source dataset.
"""

import argparse
import os
import sys
from pathlib import Path

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config


DATASET_ORDER = ["CICIDS2017", "UNSW-NB15", "CICDDoS2019"]


def latex_escape(value):
    return (
        str(value)
        .replace("\\", r"\textbackslash{}")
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


def compact_distribution(df, value_col, top_n=None):
    rows = []
    for dataset in DATASET_ORDER:
        part = df[df["dataset"] == dataset].copy()
        if part.empty:
            continue
        part[value_col] = pd.to_numeric(part[value_col], errors="coerce").fillna(0)
        total = part[value_col].sum()
        part = part.sort_values(value_col, ascending=False)
        if top_n is None or top_n <= 0 or top_n >= len(part):
            top = part.copy()
            other_value = 0
        else:
            top = part.head(top_n).copy()
            other_value = part.iloc[top_n:][value_col].sum()
        for _, row in top.iterrows():
            rows.append(
                {
                    "dataset": dataset,
                    "label": row["label"],
                    "value": row[value_col],
                    "percent": 100.0 * row[value_col] / total if total else 0.0,
                }
            )
        if other_value > 0 and top_n is not None:
            rows.append(
                {
                    "dataset": dataset,
                    "label": f"other {max(len(part) - top_n, 0)} labels",
                    "value": other_value,
                    "percent": 100.0 * other_value / total if total else 0.0,
                }
            )
    return pd.DataFrame(rows)


def write_compact_csv(path, df):
    path.parent.mkdir(parents=True, exist_ok=True)
    out = df.copy()
    out["value"] = out["value"].round().astype("int64")
    out["percent"] = out["percent"].round(4)
    out.to_csv(path, index=False)


def axis_for_dataset(df, dataset, title, width=r"\linewidth", minipage_width=r"0.32\textwidth"):
    part = df[df["dataset"] == dataset].copy().reset_index(drop=True)
    if part.empty:
        return ""
    height = max(3.2, 0.34 * len(part) + 1.2)
    ymax = len(part) + 1
    ytick = ",".join(str(i) for i in range(1, len(part) + 1))
    coords = "\n".join(
        f"({row.percent:.2f},{idx + 1})"
        for idx, row in part.iloc[::-1].reset_index(drop=True).iterrows()
    )
    # yticklabels are reversed to match the reversed coordinates.
    reversed_labels = ",".join(latex_escape(label) for label in part.iloc[::-1]["label"])
    return rf"""
\begin{{minipage}}{{{minipage_width}}}
\centering
\begin{{tikzpicture}}
\begin{{axis}}[
    xbar,
    width={width},
    height={height:.2f}cm,
    xmin=0,
    xmax=100,
    ymin=0.5,
    ymax={ymax:.1f},
    xlabel={{Flow \%}},
    title={{{latex_escape(title)}}},
    ytick={{{ytick}}},
    yticklabels={{{reversed_labels}}},
    tick label style={{font=\scriptsize}},
    label style={{font=\scriptsize}},
    title style={{font=\scriptsize}},
    nodes near coords,
    nodes near coords align={{horizontal}},
    every node near coord/.append style={{font=\tiny}},
    grid=major,
]
\addplot coordinates {{
{coords}
}};
\end{{axis}}
\end{{tikzpicture}}
\end{{minipage}}
"""


def figure_tex(df, caption, label):
    panels = [axis_for_dataset(df, dataset, dataset) for dataset in DATASET_ORDER]
    return rf"""
\begin{{figure*}}[htbp]
\centering
{''.join(panels)}
\caption{{{caption}}}
\label{{{label}}}
\end{{figure*}}
"""


def full_figure_tex(df, caption_prefix, label_prefix):
    figures = []
    for dataset in DATASET_ORDER:
        panel = axis_for_dataset(
            df,
            dataset,
            dataset,
            width=r"\linewidth",
            minipage_width=r"0.95\textwidth",
        )
        if not panel:
            continue
        figures.append(
            rf"""
\begin{{figure*}}[htbp]
\centering
{panel}
\caption{{{caption_prefix} for {latex_escape(dataset)}.}}
\label{{{label_prefix}:{dataset.lower().replace('-', '_')}}}
\end{{figure*}}
"""
        )
    return "\n".join(figures)


def main():
    parser = argparse.ArgumentParser(description="Generate pgfplots bar-chart figures from dataset statistics.")
    parser.add_argument("--sqlite_csv", default=str(config.STATS_DIR / "sqlite_flow_label_counts.csv"))
    parser.add_argument("--pkl_csv", default=str(config.STATS_DIR / "pkl_dataset_label_summary.csv"))
    parser.add_argument("--output_dir", default=str(config.FIGURES_DIR / "tex"))
    parser.add_argument("--top_n", type=int, default=5, help="Top labels for compact figures. Use 0 for no other bucket.")
    parser.add_argument(
        "--full",
        action="store_true",
        help="Also generate one full-label figure per dataset with no top-N aggregation.",
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    sqlite_df = pd.read_csv(args.sqlite_csv)
    pkl_df = pd.read_csv(args.pkl_csv)

    sqlite_compact = compact_distribution(sqlite_df, "flow_rows", args.top_n)
    pkl_compact = compact_distribution(pkl_df, "flows", args.top_n)

    write_compact_csv(output_dir / "sqlite_attack_distribution_compact.csv", sqlite_compact)
    write_compact_csv(output_dir / "pkl_attack_distribution_compact.csv", pkl_compact)

    preamble = (
        "% Add these packages to the paper preamble if not already present:\n"
        "% \\usepackage{pgfplots}\n"
        "% \\pgfplotsset{compat=1.18}\n\n"
    )
    sqlite_tex = figure_tex(
        sqlite_compact,
        "SQLite construction-stage attack-label distribution. Each panel shows the top labels and aggregates the remaining labels into an other bucket.",
        "fig:sqlite_attack_distribution",
    )
    pkl_tex = figure_tex(
        pkl_compact,
        "Final packet-backed benchmark attack-label distribution. Each panel shows the top labels and aggregates the remaining labels into an other bucket.",
        "fig:pkl_attack_distribution",
    )

    (output_dir / "sqlite_attack_distribution_figure.tex").write_text(preamble + sqlite_tex)
    (output_dir / "pkl_attack_distribution_figure.tex").write_text(preamble + pkl_tex)
    (output_dir / "attack_distribution_figures.tex").write_text(preamble + sqlite_tex + "\n" + pkl_tex)

    if args.full:
        sqlite_full = compact_distribution(sqlite_df, "flow_rows", top_n=0)
        pkl_full = compact_distribution(pkl_df, "flows", top_n=0)
        write_compact_csv(output_dir / "sqlite_attack_distribution_full.csv", sqlite_full)
        write_compact_csv(output_dir / "pkl_attack_distribution_full.csv", pkl_full)
        sqlite_full_tex = full_figure_tex(
            sqlite_full,
            "Full SQLite construction-stage attack-label distribution",
            "fig:sqlite_attack_distribution_full",
        )
        pkl_full_tex = full_figure_tex(
            pkl_full,
            "Full final packet-backed benchmark attack-label distribution",
            "fig:pkl_attack_distribution_full",
        )
        (output_dir / "sqlite_attack_distribution_full_figures.tex").write_text(preamble + sqlite_full_tex)
        (output_dir / "pkl_attack_distribution_full_figures.tex").write_text(preamble + pkl_full_tex)
        (output_dir / "attack_distribution_full_figures.tex").write_text(
            preamble + sqlite_full_tex + "\n" + pkl_full_tex
        )

    print(f"Wrote figures to {output_dir}")
    print(f"SQLite compact rows: {len(sqlite_compact)}")
    print(f"PKL compact rows: {len(pkl_compact)}")
    if args.full:
        print(f"SQLite full rows: {len(sqlite_full)}")
        print(f"PKL full rows: {len(pkl_full)}")


if __name__ == "__main__":
    main()
