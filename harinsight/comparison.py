"""Matched-cohort descriptive comparisons, not significance tests."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import pandas as pd

METRIC_EVIDENCE = {
    "p95_duration_ms": (
        "duration_count",
        "duration_coverage",
        "higher",
        "duration_capture_count",
    ),
    "median_duration_ms": (
        "duration_count",
        "duration_coverage",
        "higher",
        "duration_capture_count",
    ),
    "mean_duration_ms": (
        "duration_count",
        "duration_coverage",
        "higher",
        "duration_capture_count",
    ),
    "error_rate": ("status_count", None, "higher", "status_capture_count"),
    "response_bytes_per_capture": (
        "response_size_count",
        "response_size_coverage",
        "higher",
        "response_size_capture_count",
    ),
    "request_count_per_capture": ("request_count", None, "higher", "capture_count"),
    "cache_hit_rate_known": (
        "known_cache_count",
        "cache_evidence_coverage",
        "lower",
        "known_cache_capture_count",
    ),
    "compression_savings_pct_weighted": (
        "compression_pair_count",
        "compression_coverage",
        "lower",
        "compression_capture_count",
    ),
}
DEFAULT_METRICS = (
    "p95_duration_ms",
    "error_rate",
    "response_bytes_per_capture",
    "request_count_per_capture",
    "cache_hit_rate_known",
    "compression_savings_pct_weighted",
)
COMPARISON_COLUMNS = (
    "metric",
    "baseline_value",
    "candidate_value",
    "absolute_delta",
    "relative_delta_pct",
    "baseline_sample_count",
    "candidate_sample_count",
    "baseline_capture_count",
    "candidate_capture_count",
    "baseline_coverage",
    "candidate_coverage",
    "baseline_entry_coverage",
    "candidate_entry_coverage",
    "status",
    "is_regression",
    "reason",
)


@dataclass(frozen=True)
class RegressionThreshold:
    """Both configured limits must be exceeded. Units follow the metric."""

    relative_pct: float | None = 10.0
    absolute: float | None = None
    worse_when: str | None = None

    def __post_init__(self) -> None:
        if self.relative_pct is None and self.absolute is None:
            raise ValueError("At least one regression threshold is required")
        for value in (self.relative_pct, self.absolute):
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
            ):
                raise ValueError("Thresholds must be finite and nonnegative")
        if self.worse_when not in (None, "higher", "lower"):
            raise ValueError("worse_when must be higher or lower")


def compare_metrics(
    baseline: pd.DataFrame,
    candidate: pd.DataFrame,
    dimensions: Sequence[str],
    *,
    metrics: Sequence[str],
    thresholds: Mapping[str, RegressionThreshold],
    minimum_samples: int,
    minimum_captures: int,
    minimum_coverage: float,
) -> pd.DataFrame:
    if not metrics or any(metric not in METRIC_EVIDENCE for metric in metrics):
        raise ValueError("Unsupported comparison metrics")
    if len(set(metrics)) != len(metrics) or set(thresholds) - set(metrics):
        raise ValueError("Duplicate metrics or thresholds for unselected metrics")
    if any(not isinstance(value, RegressionThreshold) for value in thresholds.values()):
        raise TypeError("Threshold values must be RegressionThreshold instances")
    for value in (minimum_samples, minimum_captures):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("Minimum sample/capture counts must be positive integers")
    if (
        isinstance(minimum_coverage, bool)
        or not isinstance(minimum_coverage, (int, float))
        or not math.isfinite(minimum_coverage)
        or not 0 <= minimum_coverage <= 1
    ):
        raise ValueError("minimum_coverage must be between 0 and 1")
    joined = baseline.merge(
        candidate,
        on=list(dimensions),
        how="outer",
        suffixes=("_baseline", "_candidate"),
        indicator=True,
        validate="one_to_one",
    )
    rows = []
    for _, record in joined.iterrows():
        for metric in metrics:
            count_column, coverage_column, direction, capture_column = METRIC_EVIDENCE[
                metric
            ]
            before, after = record[f"{metric}_baseline"], record[f"{metric}_candidate"]
            sample_before = record[f"{count_column}_baseline"]
            sample_after = record[f"{count_column}_candidate"]
            coverage_before = (
                record[f"{coverage_column}_baseline"] if coverage_column else 1.0
            )
            coverage_after = (
                record[f"{coverage_column}_candidate"] if coverage_column else 1.0
            )
            delta = after - before
            relative = (
                100 * delta / abs(before)
                if pd.notna(before) and before != 0
                else 0.0
                if before == 0 and after == 0
                else math.nan
            )
            state, regression, reason = "comparable", pd.NA, ""
            threshold = thresholds.get(metric, RegressionThreshold())
            if record["_merge"] != "both":
                state = (
                    "new_or_unmatched"
                    if record["_merge"] == "right_only"
                    else "removed_or_unmatched"
                )
                reason = "No matching endpoint/cohort exists on the other side."
            elif pd.isna(before) or pd.isna(after):
                state, reason = "insufficient_data", "Metric is unavailable."
            elif min(sample_before, sample_after) < minimum_samples:
                state, reason = (
                    "insufficient_data",
                    "Too few known request measurements.",
                )
            elif (
                min(
                    record[f"{capture_column}_baseline"],
                    record[f"{capture_column}_candidate"],
                )
                < minimum_captures
            ):
                state, reason = "insufficient_data", "Too few distinct captures."
            elif min(coverage_before, coverage_after) < minimum_coverage:
                state, reason = "insufficient_data", "Measurement coverage is too low."
            elif (
                min(
                    record["capture_entry_coverage_baseline"],
                    record["capture_entry_coverage_candidate"],
                )
                < minimum_coverage
            ):
                state, reason = (
                    "incomplete_capture",
                    "Too many HAR entries were rejected.",
                )
            elif threshold.relative_pct is not None and pd.isna(relative):
                state, reason = (
                    "undefined_relative_change",
                    "Zero baseline; use an absolute-only threshold.",
                )
            else:
                sign = 1 if (threshold.worse_when or direction) == "higher" else -1
                limits = []
                if threshold.absolute is not None:
                    limits.append(sign * delta > threshold.absolute)
                if threshold.relative_pct is not None:
                    limits.append(sign * relative > threshold.relative_pct)
                regression = all(limits)
                reason = (
                    "Descriptive thresholds exceeded."
                    if regression
                    else "Within configured thresholds."
                )
            rows.append(
                {
                    **{name: record[name] for name in dimensions},
                    "metric": metric,
                    "baseline_value": before,
                    "candidate_value": after,
                    "absolute_delta": delta,
                    "relative_delta_pct": relative,
                    "baseline_sample_count": sample_before,
                    "candidate_sample_count": sample_after,
                    "baseline_capture_count": record[f"{capture_column}_baseline"],
                    "candidate_capture_count": record[f"{capture_column}_candidate"],
                    "baseline_coverage": coverage_before,
                    "candidate_coverage": coverage_after,
                    "baseline_entry_coverage": record[
                        "capture_entry_coverage_baseline"
                    ],
                    "candidate_entry_coverage": record[
                        "capture_entry_coverage_candidate"
                    ],
                    "status": state,
                    "is_regression": regression,
                    "reason": reason,
                }
            )
    result = pd.DataFrame(rows, columns=[*dimensions, *COMPARISON_COLUMNS])
    result["is_regression"] = result["is_regression"].astype("boolean")
    return result
