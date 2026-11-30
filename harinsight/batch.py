"""Capture-aware, privacy-default platform analysis."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

from . import journeys as _journeys
from .analysis import (
    GROUP_DIMENSIONS,
    REQUEST_COLUMNS,
    STAT_METRICS,
    HarAnalyzer,
    analysis_options,
)
from .comparison import DEFAULT_METRICS, RegressionThreshold, compare_metrics
from .normalization import EndpointNormalizer
from .privacy import EnrichmentConfig, RedactionPolicy
from .quality import (
    ISSUE_COLUMNS,
    REJECTED_COLUMNS,
    HarSource,
    load_har,
    quality_counts,
)
from .reporting import (
    cohort_key,
    endpoint_metrics,
    group_columns,
    grouped,
    statistics_frame,
)

METADATA_DIMENSIONS = (
    "scenario",
    "environment",
    "app_version",
    "browser",
    "browser_version",
    "network_condition",
    "cache_condition",
)
CAPTURE_COLUMNS = (
    "capture_id",
    "source_hash",
    "configuration_id",
    *METADATA_DIMENSIONS,
    "tags_json",
    "creator_name",
    "creator_version",
    "har_version",
    "captured_at",
    "input_entry_count",
    "request_count",
    "rejected_entry_count",
    "quality_warning_count",
    "quality_error_count",
    "browser_transfer_size_count",
    "browser_cache_flag_count",
    "resource_type_count",
    "redacted",
)
BATCH_REQUEST_COLUMNS = ("capture_id", *METADATA_DIMENSIONS, *REQUEST_COLUMNS)


@dataclass(frozen=True)
class CaptureMetadata:
    scenario: str | None = None
    environment: str | None = None
    app_version: str | None = None
    browser: str | None = None
    browser_version: str | None = None
    network_condition: str | None = None
    cache_condition: str | None = None
    tags: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if any(
            value is not None and not isinstance(value, str)
            for value in (getattr(self, name) for name in METADATA_DIMENSIONS)
        ):
            raise TypeError("Capture dimensions must be strings or None")
        if not isinstance(self.tags, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in self.tags.items()
        ):
            raise TypeError("Capture tags must map strings to strings")


@dataclass(frozen=True)
class Capture:
    source: HarSource
    capture_id: str | None = None
    metadata: CaptureMetadata = field(default_factory=CaptureMetadata)

    def __post_init__(self) -> None:
        if self.capture_id is not None and (
            not isinstance(self.capture_id, str) or not self.capture_id.strip()
        ):
            raise ValueError("capture_id must be a nonempty string")
        if not isinstance(self.metadata, CaptureMetadata):
            raise TypeError("metadata must be CaptureMetadata")


def _concat(frames: list[pd.DataFrame], columns: Sequence[str]) -> pd.DataFrame:
    populated = [frame for frame in frames if not frame.empty]
    if not populated:
        return pd.DataFrame(columns=list(columns))
    return pd.concat(populated, ignore_index=True)[list(columns)]


def _tagged(frame: pd.DataFrame, capture_id: str) -> pd.DataFrame:
    frame = frame.copy()
    frame.insert(0, "capture_id", capture_id)
    return frame


def _content_hash(data: Any) -> str:
    digest = hashlib.sha256()
    for chunk in json.JSONEncoder(sort_keys=True, ensure_ascii=True).iterencode(data):
        digest.update(chunk.encode())
    return digest.hexdigest()


class HarBatch:
    """Normalize multiple captures; each request key is (capture_id, request_id).

    Redaction is enabled by default. Inputs and metadata are never modified.
    Invalid files/log roots raise; report mode quarantines invalid entries/pages.
    """

    def __init__(
        self,
        captures: Iterable[Capture],
        *,
        validation: str = "strict",
        redaction: RedactionPolicy | None = RedactionPolicy(),
        enrichment: EnrichmentConfig | None = None,
        normalizer: EndpointNormalizer | None = None,
        duplicate_policy: str = "error",
    ) -> None:
        if duplicate_policy not in ("error", "allow"):
            raise ValueError("duplicate_policy must be 'error' or 'allow'")
        normalizer = analysis_options(validation, redaction, enrichment, normalizer)
        self._redacted = redaction is not None
        config = {
            "redaction": asdict(redaction) if redaction else None,
            "enrichment": asdict(enrichment) if enrichment else None,
            "endpoint_rules": [asdict(rule) for rule in normalizer.rules],
            "query_dimensions": normalizer.query_dimensions,
        }
        self.configuration_id = hashlib.sha256(
            json.dumps(config, sort_keys=True).encode()
        ).hexdigest()
        requests, definitions, warnings, rejected, summaries = [], [], [], [], []
        self._contexts: dict[str, dict[int, dict[str, Any]]] = {}
        seen_ids, seen_hashes = set(), set()
        for capture in captures:
            if not isinstance(capture, Capture):
                raise TypeError("captures must contain Capture objects")
            data = load_har(capture.source)
            source_hash = _content_hash(data)
            capture_id = capture.capture_id or f"capture-{source_hash}"
            if capture_id in seen_ids:
                raise ValueError("Duplicate capture_id; request keys must be unique")
            duplicate = source_hash in seen_hashes
            if duplicate and duplicate_policy == "error":
                raise ValueError(
                    "Duplicate HAR content; independent captures must be distinct"
                )
            analyzer = HarAnalyzer(
                data,
                validation=validation,
                redaction=redaction,
                enrichment=enrichment,
                normalizer=normalizer,
            )
            self._contexts[capture_id] = analyzer._context
            frame = analyzer.requests()
            dimensions = {
                name: getattr(capture.metadata, name) for name in METADATA_DIMENSIONS
            }
            browser = data["log"].get("browser", {})
            if dimensions["browser"] is None and isinstance(browser, Mapping):
                value = browser.get("name")
                dimensions["browser"] = value if isinstance(value, str) else None
            if dimensions["browser_version"] is None and isinstance(browser, Mapping):
                value = browser.get("version")
                dimensions["browser_version"] = (
                    value if isinstance(value, str) else None
                )
            for name, value in reversed(list(dimensions.items())):
                frame.insert(0, name, value)
            frame.insert(0, "capture_id", capture_id)
            requests.append(frame)
            definitions.append(_tagged(analyzer.pages(), capture_id))
            quality = analyzer.quality_report()
            if duplicate:
                quality.loc[len(quality)] = [
                    None,
                    "warning",
                    "duplicate_capture",
                    "capture",
                    "Identical HAR content admitted; runs are not independent.",
                ]
            warnings.append(_tagged(quality, capture_id))
            rejected.append(_tagged(analyzer.rejected_entries(), capture_id))
            summary = analyzer.summary().iloc[0]
            creator = data["log"].get("creator", {})
            creator = creator if isinstance(creator, Mapping) else {}
            valid_entries = [
                entry
                for index, entry in enumerate(data["log"]["entries"])
                if index in analyzer._context
            ]
            summaries.append(
                {
                    "capture_id": capture_id,
                    "source_hash": source_hash,
                    "configuration_id": self.configuration_id,
                    **dimensions,
                    "tags_json": json.dumps(
                        dict(capture.metadata.tags), sort_keys=True
                    ),
                    "creator_name": creator.get("name")
                    if isinstance(creator.get("name"), str)
                    else None,
                    "creator_version": creator.get("version")
                    if isinstance(creator.get("version"), str)
                    else None,
                    "har_version": data["log"].get("version")
                    if isinstance(data["log"].get("version"), str)
                    else None,
                    "captured_at": frame["started_at"].min(),
                    "input_entry_count": summary["input_entry_count"],
                    "request_count": summary["request_count"],
                    "rejected_entry_count": summary["rejected_entry_count"],
                    "quality_warning_count": quality["severity"].eq("warning").sum(),
                    "quality_error_count": quality["severity"].eq("error").sum(),
                    "browser_transfer_size_count": sum(
                        "_transferSize" in entry["response"] for entry in valid_entries
                    ),
                    "browser_cache_flag_count": sum(
                        any(
                            key in entry or key in entry["response"]
                            for key in (
                                "_fromCache",
                                "_fromDiskCache",
                                "_fromMemoryCache",
                            )
                        )
                        for entry in valid_entries
                    ),
                    "resource_type_count": sum(
                        "_resourceType" in entry for entry in valid_entries
                    ),
                    "redacted": self._redacted,
                }
            )
            seen_ids.add(capture_id)
            seen_hashes.add(source_hash)
        self._requests = _concat(requests, BATCH_REQUEST_COLUMNS)
        if self._requests.empty:
            self._requests = HarAnalyzer({"log": {"entries": []}}).requests()
            for name in reversed(("capture_id", *METADATA_DIMENSIONS)):
                self._requests.insert(0, name, pd.Series(dtype="string"))
        self._captures = pd.DataFrame(summaries, columns=CAPTURE_COLUMNS)
        self._captures["captured_at"] = pd.to_datetime(
            self._captures["captured_at"], utc=True
        )
        self._pages = _concat(definitions, ("capture_id", *_journeys.PAGE_COLUMNS))
        self._quality = _concat(warnings, ("capture_id", *ISSUE_COLUMNS))
        self._rejected = _concat(rejected, ("capture_id", *REJECTED_COLUMNS))

    @classmethod
    def from_files(
        cls,
        paths: Iterable[str | Path],
        *,
        metadata: CaptureMetadata | None = None,
        **options: Any,
    ) -> HarBatch:
        return cls(
            (
                Capture(Path(path), metadata=metadata or CaptureMetadata())
                for path in paths
            ),
            **options,
        )

    def requests(self) -> pd.DataFrame:
        return self._requests.copy()

    def captures(self) -> pd.DataFrame:
        return self._captures.copy()

    def quality_report(self) -> pd.DataFrame:
        return self._quality.copy()

    def quality_summary(self) -> pd.DataFrame:
        return quality_counts(self._quality)

    def rejected_entries(self) -> pd.DataFrame:
        return self._rejected.copy()

    def pages(self) -> pd.DataFrame:
        return self._pages.copy()

    def statistics(self, group_by: str | Sequence[str] | None = None) -> pd.DataFrame:
        columns = group_columns(
            group_by,
            (*GROUP_DIMENSIONS, "capture_id", *METADATA_DIMENSIONS),
        )
        return statistics_frame(self._requests, STAT_METRICS, columns)

    def _capture_counts(self, columns: Sequence[str]) -> dict[tuple[Any, ...], int]:
        return {
            cohort_key(list(key if isinstance(key, tuple) else (key,))): len(frame)
            for key, frame in grouped(self._captures, columns)
        }

    def _entry_coverages(self, columns: Sequence[str]) -> dict[tuple[Any, ...], float]:
        return {
            cohort_key(list(key if isinstance(key, tuple) else (key,))): (
                frame["request_count"]
                / frame["input_entry_count"].replace(0, float("nan"))
            )
            .fillna(1.0)
            .min()
            for key, frame in grouped(self._captures, columns)
        }

    def endpoints(
        self,
        group_by: str | Sequence[str] = ("method", "normalized_endpoint"),
    ) -> pd.DataFrame:
        columns = group_columns(
            group_by,
            (*GROUP_DIMENSIONS, "capture_id", *METADATA_DIMENSIONS),
        )
        cohorts = [
            name for name in columns if name in ("capture_id", *METADATA_DIMENSIONS)
        ]
        return endpoint_metrics(
            self._requests,
            columns,
            capture_counts=self._capture_counts(cohorts),
            capture_entry_coverages=self._entry_coverages(cohorts),
            cohort_columns=cohorts,
        )

    def _per_capture(
        self,
        function: Callable[..., pd.DataFrame],
        columns: Sequence[str],
        **options: Any,
    ) -> pd.DataFrame:
        frames = []
        requests = dict(iter(self._requests.groupby("capture_id", sort=False)))
        pages = dict(iter(self._pages.groupby("capture_id", sort=False)))
        for capture_id in self._captures["capture_id"]:
            subset = requests.get(capture_id, self._requests.iloc[:0])
            if function is _journeys.journeys:
                result = function(subset, pages.get(capture_id, self._pages.iloc[:0]))
            elif function in (_journeys.patterns, _journeys.dependencies):
                result = function(subset, self._contexts[capture_id], **options)
            else:
                result = function(subset, **options)
            frames.append(_tagged(result, capture_id))
        return _concat(frames, ("capture_id", *columns))

    def journeys(self) -> pd.DataFrame:
        return self._per_capture(_journeys.journeys, _journeys.JOURNEY_COLUMNS)

    def concurrency(self) -> pd.DataFrame:
        return self._per_capture(_journeys.concurrency, _journeys.CONCURRENCY_COLUMNS)

    def patterns(self, *, window_ms: float = 10000) -> pd.DataFrame:
        _journeys.validate_window(window_ms)
        return self._per_capture(
            _journeys.patterns, _journeys.PATTERN_COLUMNS, window_ms=window_ms
        )

    def dependencies(self) -> pd.DataFrame:
        return self._per_capture(_journeys.dependencies, _journeys.DEPENDENCY_COLUMNS)

    def compare(
        self,
        baseline: HarBatch,
        *,
        match_on: str | Sequence[str] = (
            "scenario",
            "environment",
            "browser",
            "network_condition",
            "cache_condition",
        ),
        group_by: str | Sequence[str] = ("method", "normalized_endpoint"),
        metrics: Sequence[str] = DEFAULT_METRICS,
        thresholds: Mapping[str, RegressionThreshold] | None = None,
        minimum_samples: int = 20,
        minimum_captures: int = 2,
        minimum_coverage: float = 0.8,
    ) -> pd.DataFrame:
        if not isinstance(baseline, HarBatch):
            raise TypeError("baseline must be HarBatch")
        if match_on is None:
            raise TypeError("Use an explicit empty sequence to disable cohort matching")
        if self.configuration_id != baseline.configuration_id:
            raise ValueError("Analysis configurations differ; align analysis settings")
        cohorts = group_columns(match_on, METADATA_DIMENSIONS, separate_methods=False)
        for batch in (self, baseline):
            if batch._captures["source_hash"].duplicated().any():
                raise ValueError(
                    "Duplicate HAR content is not independent comparison evidence"
                )
            if batch._captures[cohorts].isna().any().any():
                raise ValueError("Comparison match_on metadata must be present")
        dimensions = group_columns(group_by, GROUP_DIMENSIONS)
        dimensions = [*cohorts, *[name for name in dimensions if name not in cohorts]]
        if not dimensions:
            raise ValueError("Comparisons require a cohort or request dimension")
        before = endpoint_metrics(
            baseline._requests,
            dimensions,
            capture_counts=baseline._capture_counts(cohorts),
            capture_entry_coverages=baseline._entry_coverages(cohorts),
            cohort_columns=cohorts,
        )
        after = endpoint_metrics(
            self._requests,
            dimensions,
            capture_counts=self._capture_counts(cohorts),
            capture_entry_coverages=self._entry_coverages(cohorts),
            cohort_columns=cohorts,
        )
        return compare_metrics(
            before,
            after,
            dimensions,
            metrics=metrics,
            thresholds=thresholds or {},
            minimum_samples=minimum_samples,
            minimum_captures=minimum_captures,
            minimum_coverage=minimum_coverage,
        )

    def export_parquet(
        self,
        destination: str | Path,
        *,
        tables: Sequence[str] | None = None,
        allow_unredacted: bool = False,
    ) -> Path:
        from .export import export_batch

        if not isinstance(allow_unredacted, bool):
            raise TypeError("allow_unredacted must be a boolean")
        if not self._redacted and not allow_unredacted:
            raise ValueError(
                "Unredacted export requires explicit allow_unredacted=True"
            )
        return export_batch(self, destination, tables=tables)
