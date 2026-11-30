"""Shared, missing-aware statistics and byte-weighted endpoint metrics."""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from typing import Any

import pandas as pd

STAT_COLUMNS = (
    "metric",
    "count",
    "missing_count",
    "mean",
    "std",
    "min",
    "median",
    "p90",
    "p95",
    "max",
    "sum",
)
ENDPOINT_COLUMNS = (
    "request_count",
    "capture_count",
    "observed_capture_count",
    "capture_entry_coverage",
    "request_count_per_capture",
    "duration_count",
    "duration_capture_count",
    "duration_coverage",
    "mean_duration_ms",
    "median_duration_ms",
    "p95_duration_ms",
    "total_response_bytes",
    "response_bytes_per_capture",
    "response_size_count",
    "response_size_capture_count",
    "missing_response_size_count",
    "response_size_coverage",
    "status_count",
    "status_capture_count",
    "http_error_count",
    "network_error_count",
    "error_count",
    "error_rate",
    "cache_hit_count",
    "known_cache_count",
    "known_cache_capture_count",
    "unknown_cache_count",
    "cache_evidence_coverage",
    "cache_hit_rate_known",
    "compression_pair_count",
    "compression_capture_count",
    "compression_coverage",
    "compression_savings_pct_weighted",
)


def group_columns(
    group_by: str | Sequence[str] | None,
    allowed: Sequence[str],
    *,
    separate_methods: bool = True,
) -> list[str]:
    if group_by is not None and not isinstance(group_by, (str, Sequence)):
        raise TypeError("group_by must be a string or sequence of column names")
    columns = [group_by] if isinstance(group_by, str) else list(group_by or ())
    if len(set(columns)) != len(columns) or any(
        not isinstance(column, str) or column not in allowed for column in columns
    ):
        raise ValueError("Unsupported or duplicate group_by columns")
    if (
        separate_methods
        and any(name in columns for name in ("endpoint", "normalized_endpoint"))
        and "method" not in columns
    ):
        columns.insert(0, "method")
    return columns


def grouped(
    frame: pd.DataFrame,
    columns: Sequence[str],
) -> Iterable[tuple[Any, pd.DataFrame]]:
    if columns:
        return frame.groupby(list(columns), dropna=False, sort=False)
    return [((), frame)]


def key_values(key: Any, columns: Sequence[str]) -> dict[str, Any]:
    if not columns:
        return {}
    values = key if isinstance(key, tuple) else (key,)
    return dict(zip(columns, values, strict=True))


def statistics_frame(
    frame: pd.DataFrame,
    metrics: Sequence[str],
    columns: Sequence[str],
) -> pd.DataFrame:
    rows = []
    for key, subset in grouped(frame, columns):
        for metric in metrics:
            values = subset[metric]
            known = values.dropna()
            rows.append(
                {
                    **key_values(key, columns),
                    "metric": metric,
                    "count": len(known),
                    "missing_count": values.isna().sum(),
                    "mean": known.mean(),
                    "std": known.std(),
                    "min": known.min(),
                    "median": known.median() if len(known) else math.nan,
                    "p90": known.quantile(0.90),
                    "p95": known.quantile(0.95),
                    "max": known.max(),
                    "sum": known.sum(min_count=1),
                }
            )
    return pd.DataFrame(rows, columns=[*columns, *STAT_COLUMNS])


def cohort_key(values: Sequence[Any]) -> tuple[Any, ...]:
    return tuple(None if pd.isna(value) else value for value in values)


def endpoint_metrics(
    frame: pd.DataFrame,
    columns: Sequence[str],
    *,
    capture_counts: dict[tuple[Any, ...], int] | None = None,
    capture_entry_coverages: dict[tuple[Any, ...], float] | None = None,
    cohort_columns: Sequence[str] = (),
) -> pd.DataFrame:
    rows = []
    for key, subset in grouped(frame, columns):
        if subset.empty:
            continue
        dimensions = key_values(key, columns)
        count = len(subset)
        captures = (
            capture_counts[cohort_key([dimensions[name] for name in cohort_columns])]
            if capture_counts is not None
            else subset["capture_id"].nunique()
            if "capture_id" in subset
            else 1
        )
        duration = subset["duration_ms"].dropna()
        sizes = subset["response_transfer_bytes"].dropna()
        status = subset["status"].dropna()
        http_errors = status.between(400, 599).sum()
        network_errors = status.eq(0).sum()
        cache = subset["served_from_cache"].dropna()
        pairs = subset.loc[
            subset["decoded_body_bytes"].gt(0)
            & subset["compression_ratio"].ge(0)
            & subset["compression_saved_bytes"].notna()
        ]
        decoded = pairs["decoded_body_bytes"].sum()

        def evidence_captures(index: pd.Index) -> int:
            if not len(index):
                return 0
            return (
                subset.loc[index, "capture_id"].nunique()
                if "capture_id" in subset
                else 1
            )

        rows.append(
            {
                **dimensions,
                "request_count": count,
                "capture_count": captures,
                "observed_capture_count": evidence_captures(subset.index),
                "capture_entry_coverage": capture_entry_coverages[
                    cohort_key([dimensions[name] for name in cohort_columns])
                ]
                if capture_entry_coverages is not None
                else 1.0,
                "request_count_per_capture": count / captures,
                "duration_count": len(duration),
                "duration_capture_count": evidence_captures(duration.index),
                "duration_coverage": len(duration) / count,
                "mean_duration_ms": duration.mean(),
                "median_duration_ms": duration.median() if len(duration) else math.nan,
                "p95_duration_ms": duration.quantile(0.95),
                "total_response_bytes": sizes.sum(min_count=1),
                "response_bytes_per_capture": sizes.sum(min_count=1) / captures,
                "response_size_count": len(sizes),
                "response_size_capture_count": evidence_captures(sizes.index),
                "missing_response_size_count": count - len(sizes),
                "response_size_coverage": len(sizes) / count,
                "status_count": len(status),
                "status_capture_count": evidence_captures(status.index),
                "http_error_count": http_errors,
                "network_error_count": network_errors,
                "error_count": http_errors + network_errors,
                "error_rate": (http_errors + network_errors) / len(status)
                if len(status)
                else math.nan,
                "cache_hit_count": cache.sum(),
                "known_cache_count": len(cache),
                "known_cache_capture_count": evidence_captures(cache.index),
                "unknown_cache_count": count - len(cache),
                "cache_evidence_coverage": len(cache) / count,
                "cache_hit_rate_known": cache.mean() if len(cache) else math.nan,
                "compression_pair_count": len(pairs),
                "compression_capture_count": evidence_captures(pairs.index),
                "compression_coverage": len(pairs) / count,
                "compression_savings_pct_weighted": 100
                * pairs["compression_saved_bytes"].sum()
                / decoded
                if decoded > 0
                else math.nan,
            }
        )
    return pd.DataFrame(rows, columns=[*columns, *ENDPOINT_COLUMNS])
