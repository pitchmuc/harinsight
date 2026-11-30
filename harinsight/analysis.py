"""Analyze HAR requests locally. Durations are milliseconds; sizes are bytes."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import pandas as pd

from . import journeys as _journeys
from .normalization import EndpointNormalizer
from .privacy import ENRICHMENT_COLUMNS, EnrichmentConfig, RedactionPolicy, enrich
from .quality import (
    ISSUE_COLUMNS,
    REJECTED_COLUMNS,
    HarSource,
    audit_entry,
    load_har,
    quality_counts,
    validate_entry,
)
from .quality import (
    header_values as _headers,
)
from .quality import (
    number as _number,
)
from .reporting import endpoint_metrics, group_columns, statistics_frame

if TYPE_CHECKING:
    from matplotlib.axes import Axes

TIMING_PHASES = ("blocked", "dns", "connect", "send", "wait", "receive", "ssl")
_SIZE_COLUMNS = (
    "request_headers_bytes",
    "request_body_bytes",
    "request_bytes",
    "response_headers_bytes",
    "response_body_bytes",
    "response_transfer_bytes",
    "decoded_body_bytes",
    "compression_saved_bytes",
    "compression_ratio",
    "compression_savings_pct",
)
_CACHE_COLUMNS = (
    "cache_control",
    "request_cache_control",
    "cache_policy",
    "cache_source",
    "served_from_cache",
    "revalidated",
    "no_store",
    "requires_revalidation",
    "freshness_lifetime_seconds",
    "age_seconds",
    "freshness_remaining_seconds",
    "is_fresh",
    "etag",
    "last_modified",
    "expires",
    "vary",
)
_BASE_COLUMNS = (
    "request_id",
    "url",
    "method",
    "endpoint",
    "host",
    "path",
    "page_id",
    "started_at",
    "start_ms",
    "duration_ms",
    "status",
    "resource_type",
    "mime_type",
    *_SIZE_COLUMNS,
    "content_encoding",
    "is_compressed",
    *_CACHE_COLUMNS,
    *(f"{phase}_ms" for phase in TIMING_PHASES),
)


REQUEST_COLUMNS = (
    *_BASE_COLUMNS,
    "normalized_endpoint",
    "endpoint_rule",
    "transfer_size_source",
    "compression_source",
    *ENRICHMENT_COLUMNS,
    "initiator_type",
)
STAT_METRICS = (
    "duration_ms",
    *(f"{phase}_ms" for phase in TIMING_PHASES),
    *_SIZE_COLUMNS,
)
GROUP_DIMENSIONS = (
    "endpoint",
    "normalized_endpoint",
    "host",
    "method",
    "status",
    "resource_type",
    "page_id",
    "operation",
)


def _url_identity(value: str | None) -> str | None:
    return hashlib.sha256(value.encode()).hexdigest() if value is not None else None


def _directives(value: str) -> dict[str, str | None]:
    # Quoted values (such as private="field1,field2") may contain commas.
    result: dict[str, str | None] = {}
    for part in re.split(r',(?=(?:[^"]*"[^"]*")*[^"]*$)', value):
        name, separator, argument = part.strip().partition("=")
        if name:
            result[name.lower()] = argument.strip().strip('"') if separator else None
    return result


def _seconds(value: str | None) -> float:
    number = (
        float(value)
        if value is not None and value.isascii() and value.isdigit()
        else math.nan
    )
    return number if math.isfinite(number) else math.nan


def _http_date(value: str | None) -> datetime | None:
    if not value:
        return None
    # Invalid HTTP date headers are observable input, not valid freshness data.
    try:
        return parsedate_to_datetime(value)
    except (ValueError, TypeError, OverflowError):
        return None


def _cache_analysis(
    entry: Mapping[str, Any], headers: dict[str, str], request_headers: dict[str, str]
) -> dict[str, Any]:
    directives = _directives(headers.get("cache-control", ""))
    request_directives = _directives(request_headers.get("cache-control", ""))
    no_store = "no-store" in directives or "no-store" in request_directives
    revalidation = (
        "no-cache" in directives
        or "no-cache" in request_directives
        or "no-cache" in headers.get("pragma", "").lower()
        or "no-cache" in request_headers.get("pragma", "").lower()
        or _seconds(request_directives.get("max-age")) == 0
    )
    lifetime = _seconds(directives.get("max-age"))
    if math.isnan(lifetime):
        expires, date = (
            _http_date(headers.get("expires")),
            _http_date(headers.get("date")),
        )
        if expires and date and expires.tzinfo and date.tzinfo:
            lifetime = max(0.0, (expires - date).total_seconds())
    age = _seconds(headers.get("age"))
    # Age alone omits apparent age and response delay. Do not claim freshness
    # when HAR headers cannot establish the RFC current-age calculation.
    remaining = math.nan
    date = _http_date(headers.get("date"))
    if date and date.tzinfo and not math.isnan(lifetime):
        start = pd.to_datetime(entry["startedDateTime"], utc=True)
        duration = _number(entry.get("time"))
        if not math.isnan(duration):
            delay = duration / 1000
            response_time = start + pd.Timedelta(seconds=delay)
            apparent_age = max(
                0.0, (response_time.to_pydatetime(warn=False) - date).total_seconds()
            )
            current_age = max(apparent_age, (0.0 if math.isnan(age) else age) + delay)
            remaining = lifetime - current_age
    response = entry["response"]
    if (
        entry.get("_fromMemoryCache") is True
        or response.get("_fromMemoryCache") is True
    ):
        source, served = "memory", True
    elif entry.get("_fromDiskCache") is True or response.get("_fromDiskCache") is True:
        source, served = "disk", True
    elif entry.get("_fromCache") is True or response.get("_fromCache") is True:
        source, served = "cache", True
    elif response.get("status") == 304:
        source, served = "revalidated", False
    else:
        source, served = "unknown", pd.NA
    policy = (
        "no-store"
        if no_store
        else "revalidate"
        if revalidation
        else "private"
        if "private" in directives
        else "public"
        if "public" in directives
        else "explicit-freshness"
        if not math.isnan(lifetime)
        else "unspecified"
    )
    return {
        "cache_control": headers.get("cache-control", ""),
        "request_cache_control": request_headers.get("cache-control", ""),
        "cache_policy": policy,
        "cache_source": source,
        "served_from_cache": served,
        "revalidated": response.get("status") == 304,
        "no_store": no_store,
        "requires_revalidation": revalidation,
        "freshness_lifetime_seconds": lifetime,
        "age_seconds": age,
        "freshness_remaining_seconds": remaining,
        "is_fresh": remaining > 0 and not no_store and not revalidation
        if not math.isnan(remaining)
        else pd.NA,
        "etag": headers.get("etag"),
        "last_modified": headers.get("last-modified"),
        "expires": headers.get("expires"),
        "vary": headers.get("vary"),
    }


def _cache_header_issues(
    entry: Mapping[str, Any], request_id: int
) -> list[dict[str, Any]]:
    headers = _headers(entry["response"])
    fields = []
    for name in ("date", "expires", "last-modified"):
        if name in headers:
            date = _http_date(headers[name])
            if date is None or date.tzinfo is None:
                fields.append(("invalid_http_date", f"response.headers.{name}"))
    if "age" in headers and math.isnan(_seconds(headers["age"])):
        fields.append(("invalid_cache_age", "response.headers.age"))
    for message_name, message in (
        ("request", entry["request"]),
        ("response", entry["response"]),
    ):
        directives = _directives(_headers(message).get("cache-control", ""))
        for name in ("max-age", "s-maxage"):
            if name in directives and math.isnan(_seconds(directives[name])):
                fields.append(
                    ("invalid_cache_directive", f"{message_name}.headers.cache-control")
                )
    return [
        {
            "request_id": request_id,
            "severity": "warning",
            "code": code,
            "field": field,
            "message": "Invalid cache header is not valid freshness evidence.",
        }
        for code, field in fields
    ]


def analysis_options(
    validation: str,
    redaction: RedactionPolicy | None,
    enrichment: EnrichmentConfig | None,
    normalizer: EndpointNormalizer | None,
) -> EndpointNormalizer:
    if validation not in ("strict", "report"):
        raise ValueError("validation must be 'strict' or 'report'")
    for value, kind in (
        (redaction, RedactionPolicy),
        (enrichment, EnrichmentConfig),
        (normalizer, EndpointNormalizer),
    ):
        if value is not None and not isinstance(value, kind):
            raise TypeError("Analysis options must use their configuration classes")
    if (
        redaction
        and enrichment
        and not set(enrichment.query_parameters).issubset(
            redaction.allowed_query_parameters
        )
    ):
        raise ValueError("Enriched query fields must be approved by redaction")
    normalizer = normalizer or EndpointNormalizer()
    if redaction and not set(normalizer.query_dimensions).issubset(
        redaction.allowed_query_parameters
    ):
        raise ValueError("Endpoint query dimensions must be approved by redaction")
    return normalizer


class HarAnalyzer:
    """Load a HAR path, JSON string, or decoded mapping without network access.

    Optional/browser-specific fields may be absent. Unknown measurements remain
    NaN (or pd.NA for booleans), never zero. Reports are independent copies.
    """

    def __init__(
        self,
        source: HarSource,
        *,
        validation: str = "strict",
        redaction: RedactionPolicy | None = None,
        enrichment: EnrichmentConfig | None = None,
        normalizer: EndpointNormalizer | None = None,
    ) -> None:
        normalizer = analysis_options(validation, redaction, enrichment, normalizer)
        data = load_har(source)
        entries = data["log"]["entries"]
        rows, issues, rejected = [], [], []
        self._context: dict[int, dict[str, Any]] = {}
        for index, entry in enumerate(entries):
            try:
                validate_entry(entry)
                row = self._request_row(index, entry)
                entry_issues = audit_entry(entry, row)
                entry_issues.extend(_cache_header_issues(entry, index))
                enriched, enrichment_issues = enrich(entry, enrichment, redaction)
                row.update(enriched)
                for code, field in enrichment_issues:
                    entry_issues.append(
                        {
                            "request_id": index,
                            "severity": "warning",
                            "code": code,
                            "field": field,
                            "message": "Enrichment is unavailable or invalid.",
                        }
                    )
                normalized, rule = normalizer.normalize(
                    row["url"],
                    row["method"],
                )
                if redaction:
                    row = redaction.row(row)
                    normalized = redaction.url(normalized)
                row["normalized_endpoint"], row["endpoint_rule"] = normalized, rule
                initiator = entry.get("_initiator", {})
                if not isinstance(initiator, Mapping):
                    initiator = {}
                elif any(
                    initiator.get(name) is not None
                    and not isinstance(initiator[name], str)
                    for name in ("url", "type")
                ):
                    entry_issues.append(
                        {
                            "request_id": index,
                            "severity": "warning",
                            "code": "invalid_initiator",
                            "field": "_initiator",
                            "message": "Invalid initiator is not used for links.",
                        }
                    )
                    initiator = {}
                row["initiator_type"] = initiator.get("type")
                request = entry["request"]
                fingerprint = hashlib.sha256(
                    json.dumps(
                        [request["method"], request["url"], request.get("postData")],
                        sort_keys=True,
                        allow_nan=False,
                    ).encode()
                ).hexdigest()
                response_headers = _headers(entry["response"])
                target = entry["response"].get("redirectURL") or response_headers.get(
                    "location"
                )
                self._context[index] = {
                    "url": _url_identity(request["url"]),
                    "fingerprint": fingerprint,
                    "initiator_url": _url_identity(initiator.get("url")),
                    "redirect_url": _url_identity(urljoin(request["url"], target))
                    if target
                    else None,
                }
                issues.extend(entry_issues)
                rows.append(row)
            except (
                KeyError,
                TypeError,
                ValueError,
                AttributeError,
                OverflowError,
            ) as error:
                message = (
                    f"Invalid HAR entry {index}: fields or measurements are invalid "
                    f"({type(error).__name__})."
                )
                if validation == "strict":
                    raise ValueError(message) from None
                rejected.append(
                    {"request_id": index, "code": "invalid_entry", "message": message}
                )
                issues.append(
                    {
                        "request_id": index,
                        "severity": "error",
                        "code": "invalid_entry",
                        "field": "entry",
                        "message": message,
                    }
                )
        self._pages, page_issues = _journeys.parse_pages(
            data["log"], redaction, validation
        )
        issues.extend(page_issues)
        self._issues = pd.DataFrame(issues, columns=ISSUE_COLUMNS)
        self._rejected = pd.DataFrame(rejected, columns=REJECTED_COLUMNS)
        self._entry_count = len(entries)
        self._requests = pd.DataFrame(rows, columns=REQUEST_COLUMNS)
        numeric = [
            "start_ms",
            "duration_ms",
            "status",
            *_SIZE_COLUMNS,
            *(f"{phase}_ms" for phase in TIMING_PHASES),
            "freshness_lifetime_seconds",
            "age_seconds",
            "freshness_remaining_seconds",
        ]
        self._requests[numeric] = self._requests[numeric].astype(float)
        self._requests["request_id"] = self._requests["request_id"].astype(int)
        self._requests.index = pd.Index(self._requests["request_id"].tolist())
        self._requests["started_at"] = pd.to_datetime(
            self._requests["started_at"], utc=True
        )
        self._requests["start_ms"] = (
            self._requests["started_at"] - self._requests["started_at"].min()
        ).dt.total_seconds() * 1000
        for column in (
            "served_from_cache",
            "is_fresh",
            "is_compressed",
            "revalidated",
            "no_store",
            "requires_revalidation",
        ):
            self._requests[column] = self._requests[column].astype("boolean")
        page_ids = set(self._pages["page_id"])
        for row in self._requests.itertuples():
            if row.page_id is not None and row.page_id not in page_ids:
                self._issues.loc[len(self._issues)] = [
                    row.request_id,
                    "warning",
                    "unknown_page_reference",
                    "pageref",
                    "Request refers to an unavailable page definition.",
                ]

    @staticmethod
    def _request_row(index: int, entry: Mapping[str, Any]) -> dict[str, Any]:
        request, response = entry["request"], entry["response"]
        url = request["url"]
        parts = urlsplit(url)
        endpoint = urlunsplit(
            (
                parts.scheme.lower(),
                parts.netloc.rsplit("@", 1)[-1].lower(),
                parts.path or "/",
                "",
                "",
            )
        )
        started_at = pd.to_datetime(entry["startedDateTime"], utc=True, errors="raise")
        if pd.isna(started_at):
            raise ValueError("startedDateTime must be a valid timestamp")
        headers, request_headers = _headers(response), _headers(request)
        cache = _cache_analysis(entry, headers, request_headers)
        content = response.get("content", {})
        request_headers_size = _number(request.get("headersSize"))
        request_body_size = _number(request.get("bodySize"))
        response_headers_size = _number(response.get("headersSize"))
        response_body_size = _number(response.get("bodySize"))
        decoded = _number(content.get("size"))
        status = _number(response["status"])
        method = request["method"]
        no_body = (
            method.upper() == "HEAD" or status in (204, 205, 304) or 100 <= status < 200
        )
        saved = _number(content.get("compression"), signed=True)
        compression_source = "content.compression" if pd.notna(saved) else "body_sizes"
        if no_body:
            saved, ratio, savings_pct = math.nan, math.nan, math.nan
            compression_source = "bodyless"
        else:
            if math.isnan(saved) and not (
                cache["served_from_cache"] is True and response_body_size == 0
            ):
                saved = decoded - response_body_size
            encoded = decoded - saved
            ratio = encoded / decoded if decoded > 0 and encoded >= 0 else math.nan
            savings_pct = 100 * (1 - ratio)
            if pd.isna(ratio):
                compression_source = "unknown"
        transfer = _number(response.get("_transferSize"))
        transfer_source = "browser_extension"
        if math.isnan(transfer):
            transfer = response_headers_size + response_body_size
            transfer_source = "headers_plus_body" if pd.notna(transfer) else "unknown"
        encoding = headers.get("content-encoding", "")
        compressed = (
            any(part.strip().lower() != "identity" for part in encoding.split(","))
            if encoding
            else pd.NA
        )
        row = {
            "request_id": index,
            "url": url,
            "method": method,
            "endpoint": endpoint,
            "host": parts.hostname or "",
            "path": parts.path or "/",
            "page_id": entry.get("pageref"),
            "started_at": started_at,
            "duration_ms": _number(entry.get("time")),
            "status": status,
            "resource_type": entry.get("_resourceType"),
            "mime_type": content.get("mimeType"),
            "request_headers_bytes": request_headers_size,
            "request_body_bytes": request_body_size,
            "request_bytes": request_headers_size + request_body_size,
            "response_headers_bytes": response_headers_size,
            "response_body_bytes": response_body_size,
            "response_transfer_bytes": transfer,
            "decoded_body_bytes": decoded,
            "compression_saved_bytes": saved,
            "compression_ratio": ratio,
            "compression_savings_pct": savings_pct,
            "content_encoding": encoding,
            "is_compressed": compressed,
            "transfer_size_source": transfer_source,
            "compression_source": compression_source,
            **cache,
        }
        row.update(
            {
                f"{phase}_ms": _number(entry.get("timings", {}).get(phase))
                for phase in TIMING_PHASES
            }
        )
        return row

    def requests(self) -> pd.DataFrame:
        """One row per request, in HAR order, with a stable integer request_id."""
        return self._requests.copy()

    def timings(self) -> pd.DataFrame:
        """Request duration and phases; ssl is a subset of connect, not additive."""
        return self._requests[
            [
                "request_id",
                "url",
                "started_at",
                "start_ms",
                "duration_ms",
                *(f"{phase}_ms" for phase in TIMING_PHASES),
            ]
        ].copy()

    def sizes(self) -> pd.DataFrame:
        """Body/transfer sizes and compression ratio (encoded / decoded body)."""
        return self._requests[
            [
                "request_id",
                "url",
                *_SIZE_COLUMNS,
                "content_encoding",
                "is_compressed",
                "transfer_size_source",
                "compression_source",
            ]
        ].copy()

    def caching(self) -> pd.DataFrame:
        """Observed cache evidence and private-cache policy, not a hit prediction."""
        return self._requests[["request_id", "url", "status", *_CACHE_COLUMNS]].copy()

    def summary(self) -> pd.DataFrame:
        """Aggregate traffic; wall time differs from summed overlapping durations."""
        frame = self._requests
        end = frame["start_ms"] + frame["duration_ms"]
        result: dict[str, Any] = {
            "request_count": len(frame),
            "input_entry_count": self._entry_count,
            "rejected_entry_count": len(self._rejected),
            "quality_warning_count": self._issues["severity"].eq("warning").sum(),
            "duration_count": frame["duration_ms"].count(),
            "duration_coverage": frame["duration_ms"].notna().mean(),
            "wall_time_is_partial": frame["duration_ms"].isna().any(),
            "wall_time_ms": end.max() if len(frame) else 0.0,
            "total_duration_ms": frame["duration_ms"].sum(min_count=1),
            "mean_duration_ms": frame["duration_ms"].mean(),
            "cache_hit_count": frame["served_from_cache"].sum(),
            "unknown_cache_count": frame["served_from_cache"].isna().sum(),
            "revalidated_count": frame["revalidated"].sum(),
        }
        for lower in (100, 200, 300, 400, 500):
            result[f"status_{lower // 100}xx_count"] = (
                frame["status"].between(lower, lower + 99).sum()
            )
        for column in (
            "request_bytes",
            "response_transfer_bytes",
            "decoded_body_bytes",
        ):
            result[f"total_{column}"] = frame[column].sum(min_count=1)
            result[f"missing_{column}_count"] = frame[column].isna().sum()
        return pd.DataFrame([result])

    def statistics(self, group_by: str | Sequence[str] | None = None) -> pd.DataFrame:
        """Long-form count/missing/mean/std/min/median/p90/p95/max/sum statistics.

        group_by accepts one or multiple request dimensions. Endpoint grouping
        always separates HTTP methods.
        Standard deviation is sample standard deviation (ddof=1).
        """
        columns = group_columns(group_by, GROUP_DIMENSIONS)
        return statistics_frame(self._requests, STAT_METRICS, columns)

    def endpoints(self) -> pd.DataFrame:
        """Group by method + origin/path, ignoring query strings and fragments.

        Paths are not guessed or normalized into server-side route templates.
        """
        return endpoint_metrics(
            self._requests,
            ["method", "endpoint"],
            capture_entry_coverages={
                (): len(self._requests) / self._entry_count
                if self._entry_count
                else 1.0,
            },
        )

    def quality_report(self) -> pd.DataFrame:
        """Value-free warnings/errors, including explicitly rejected entries."""
        return self._issues.copy()

    def quality_summary(self) -> pd.DataFrame:
        return quality_counts(self._issues)

    def rejected_entries(self) -> pd.DataFrame:
        """Original request IDs and reasons only; never raw rejected content."""
        return self._rejected.copy()

    def pages(self) -> pd.DataFrame:
        return self._pages.copy()

    def journeys(self) -> pd.DataFrame:
        return _journeys.journeys(self._requests, self._pages)

    def concurrency(self) -> pd.DataFrame:
        return _journeys.concurrency(self._requests)

    def patterns(self, *, window_ms: float = 10000) -> pd.DataFrame:
        return _journeys.patterns(self._requests, self._context, window_ms)

    def dependencies(self) -> pd.DataFrame:
        return _journeys.dependencies(self._requests, self._context)

    def plot_waterfall(
        self, request_ids: Sequence[int] | None = None, *, ax: Axes | None = None
    ) -> Axes:
        """Plot selected requests at their start offsets; return a Matplotlib Axes.

        Outline = reported duration; colored phases = known timing values.
        Unknown phases have no inferred width; SSL remains inside connect.
        """
        import matplotlib.pyplot as plt

        frame = self._requests
        if request_ids is not None:
            ids = list(request_ids)
            if not ids or any(
                isinstance(value, bool)
                or not isinstance(value, int)
                or value not in frame.index
                for value in ids
            ):
                raise ValueError(
                    "request_ids must contain existing integer request IDs"
                )
            frame = frame.loc[ids]
        frame = frame.sort_values("start_ms", kind="stable")
        if frame.empty:
            raise ValueError("Cannot plot an empty HAR")
        if ax is None:
            _, ax = plt.subplots(figsize=(12, max(3, len(frame) * 0.35)))
        colors = plt.get_cmap("tab10")
        seen_phases: set[str] = set()
        for y, (_, row) in enumerate(frame.iterrows()):
            left = row["start_ms"]
            for phase_index, phase in enumerate(TIMING_PHASES[:-1]):
                width = row[f"{phase}_ms"]
                if pd.notna(width):
                    ax.barh(
                        y,
                        width,
                        left=left,
                        color=colors(phase_index),
                        label=phase if phase not in seen_phases else None,
                    )
                    seen_phases.add(phase)
                    left += width
            if pd.notna(row["duration_ms"]):
                ax.barh(
                    y,
                    row["duration_ms"],
                    left=row["start_ms"],
                    facecolor="none",
                    edgecolor="black",
                )
        ax.set_yticks(range(len(frame)))
        ax.set_yticklabels(
            [
                f"{row.request_id}: {row.method} {row.endpoint}"
                for row in frame.itertuples()
            ]
        )
        ax.invert_yaxis()
        ax.set_xlabel("Milliseconds since first request")
        ax.set_title("HAR waterfall (outline: duration; colors: known phases)")
        if seen_phases:
            ax.legend(title="SSL is included in connect")
        return ax

    def plot_request(self, request_id: int, *, ax: Axes | None = None) -> Axes:
        """Visualize one request, selected by its request_id."""
        return self.plot_waterfall([request_id], ax=ax)

    def plot_endpoints(self, *, top: int = 20, ax: Axes | None = None) -> Axes:
        """Compare endpoints by descending mean request duration."""
        import matplotlib.pyplot as plt

        if isinstance(top, bool) or not isinstance(top, int) or top < 1:
            raise ValueError("top must be a positive integer")
        frame = self.endpoints().dropna(subset=["mean_duration_ms"])
        if frame.empty:
            raise ValueError("No known endpoint durations to plot")
        frame = frame.nlargest(top, "mean_duration_ms").iloc[::-1]
        if ax is None:
            _, ax = plt.subplots(figsize=(10, max(3, len(frame) * 0.4)))
        ax.barh(frame["method"] + " " + frame["endpoint"], frame["mean_duration_ms"])
        ax.set_xlabel("Mean request duration (ms)")
        ax.set_title("Endpoint duration comparison")
        return ax
