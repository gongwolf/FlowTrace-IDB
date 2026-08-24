import os
import re
from typing import Iterable

import pandas as pd
from sklearn.model_selection import train_test_split


DEFAULT_GROUP_CANDIDATES = (
    "flow_uid",
    "session_key",
    "source_file",
    "Flow ID",
    "flow_id",
    "baseline_group_id",
    "baseline_row_id",
)


def slugify_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", value.strip()).strip("_").lower() or "dataset"


def derive_manifest_path(base_path: str | None, dataset_name: str) -> str | None:
    if not base_path:
        return None

    root, ext = os.path.splitext(base_path)
    ext = ext or ".csv"
    if dataset_name == "ALL DATASETS":
        return f"{root}{ext}"
    return f"{root}.{slugify_name(dataset_name)}{ext}"


def resolve_group_column(df: pd.DataFrame, requested_col: str, candidates: Iterable[str] | None = None) -> str:
    if requested_col in df.columns:
        return requested_col

    for candidate in candidates or DEFAULT_GROUP_CANDIDATES:
        if candidate in df.columns:
            return candidate

    raise ValueError(
        f"Unable to resolve a grouping column. Requested '{requested_col}', "
        f"available columns: {sorted(df.columns.tolist())}"
    )


def _validate_group_labels(group_df: pd.DataFrame, label_col: str, group_col: str) -> None:
    label_counts = group_df.groupby(group_col)[label_col].nunique(dropna=False)
    invalid_groups = label_counts[label_counts != 1]
    if not invalid_groups.empty:
        examples = invalid_groups.index[:5].tolist()
        raise ValueError(
            f"Grouping column '{group_col}' spans multiple labels for {len(invalid_groups)} groups. "
            f"Examples: {examples}"
        )


def _build_group_frame(
    df: pd.DataFrame,
    label_col: str,
    group_col: str,
    dataset_col: str = "dataset",
    metadata_cols: Iterable[str] | None = None,
) -> pd.DataFrame:
    metadata_cols = list(metadata_cols or [])
    aggregation = {label_col: "first"}
    if dataset_col in df.columns:
        aggregation[dataset_col] = "first"
    for column_name in metadata_cols:
        if column_name in df.columns and column_name not in aggregation and column_name != group_col:
            aggregation[column_name] = "first"

    grouped = df.groupby(group_col, dropna=False)
    group_df = grouped.agg(aggregation).reset_index()
    group_df["group_size"] = grouped.size().to_numpy()
    _validate_group_labels(group_df, label_col=label_col, group_col=group_col)
    return group_df


def _is_valid_stratifier(series: pd.Series) -> bool:
    counts = series.value_counts(dropna=False)
    return len(counts) > 1 and int(counts.min()) >= 2


def create_group_split_manifest(
    df: pd.DataFrame,
    label_col: str,
    group_col: str,
    test_size: float,
    random_state: int,
    dataset_col: str = "dataset",
    metadata_cols: Iterable[str] | None = None,
) -> pd.DataFrame:
    group_df = _build_group_frame(
        df,
        label_col=label_col,
        group_col=group_col,
        dataset_col=dataset_col,
        metadata_cols=metadata_cols,
    )

    stratify_series = None
    if dataset_col in group_df.columns:
        dataset_label = group_df[dataset_col].astype(str) + "::" + group_df[label_col].astype(str)
        if _is_valid_stratifier(dataset_label):
            stratify_series = dataset_label

    if stratify_series is None:
        label_series = group_df[label_col].astype(str)
        if _is_valid_stratifier(label_series):
            stratify_series = label_series

    try:
        train_groups, test_groups = train_test_split(
            group_df[group_col].to_numpy(),
            test_size=test_size,
            random_state=random_state,
            stratify=stratify_series,
        )
    except ValueError:
        train_groups, test_groups = train_test_split(
            group_df[group_col].to_numpy(),
            test_size=test_size,
            random_state=random_state,
            stratify=None,
        )

    manifest_df = group_df.copy()
    manifest_df["split"] = "train"
    manifest_df.loc[manifest_df[group_col].isin(set(test_groups)), "split"] = "test"
    return manifest_df


def apply_group_split_manifest(
    df: pd.DataFrame,
    manifest_df: pd.DataFrame,
    group_col: str,
) -> pd.DataFrame:
    split_df = manifest_df[[group_col, "split"]].drop_duplicates()
    merged_df = df.merge(split_df, on=group_col, how="left", validate="many_to_one")
    missing_mask = merged_df["split"].isna()
    if missing_mask.any():
        missing_groups = merged_df.loc[missing_mask, group_col].drop_duplicates().tolist()[:5]
        raise ValueError(
            f"Split manifest is missing assignments for {int(missing_mask.sum())} rows. "
            f"Example groups: {missing_groups}"
        )
    return merged_df


def split_dataframe_by_group(
    df: pd.DataFrame,
    label_col: str,
    group_col: str,
    test_size: float,
    random_state: int,
    dataset_col: str = "dataset",
    metadata_cols: Iterable[str] | None = None,
    manifest_in_path: str | None = None,
    manifest_out_path: str | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    if manifest_in_path:
        manifest_df = pd.read_csv(manifest_in_path)
    else:
        manifest_df = create_group_split_manifest(
            df,
            label_col=label_col,
            group_col=group_col,
            test_size=test_size,
            random_state=random_state,
            dataset_col=dataset_col,
            metadata_cols=metadata_cols,
        )

    if manifest_out_path:
        os.makedirs(os.path.dirname(manifest_out_path) or ".", exist_ok=True)
        manifest_df.to_csv(manifest_out_path, index=False)

    split_df = apply_group_split_manifest(df, manifest_df, group_col=group_col)
    return split_df, manifest_df
