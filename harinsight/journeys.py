"""Observed intervals and explicitly inferred browser request relationships."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

import pandas as pd

from .privacy import RedactionPolicy
from .quality import number

PAGE_COLUMNS = ("page_id", "title", "started_at", "on_content_load_ms", "on_load_ms")
CONCURRENCY_COLUMNS = ("time_ms", "active_requests")
PATTERN_COLUMNS = (
    "previous_request_id",
    "request_id",
    "pattern",
    "gap_ms",
    "previous_status",
    "inferred",
    "evidence",
)
DEPENDENCY_COLUMNS = (
    "parent_request_id",
    "request_id",
    "relationship",
    "inferred",
    "evidence",
)
JOURNEY_COLUMNS = (
    "page_id",
    "request_count",
    "first_request_delay_ms",
    "wall_time_ms",
    "duration_count",
    "duration_coverage",
    "peak_concurrency",
    "on_content_load_ms",
    "on_load_ms",
)


def parse_pages(
    log: Mapping[str, Any],
    policy: RedactionPolicy | None,
    mode: str,
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    rows, issues = [], []
    pages = log.get("pages", [])
    if not isinstance(pages, list):
        raise ValueError("HAR log.pages must be a list")
    seen = set()
    for index, page in enumerate(pages):
        try:
            if (
                not isinstance(page, Mapping)
                or not isinstance(page.get("id"), str)
                or not isinstance(page.get("startedDateTime"), str)
                or not isinstance(page.get("pageTimings", {}), Mapping)
                or (
                    page.get("title") is not None and not isinstance(page["title"], str)
                )
                or page["id"] in seen
            ):
                raise ValueError("Invalid page fields or duplicate page ID")
            timestamp = pd.to_datetime(
                page["startedDateTime"], utc=True, errors="raise"
            )
            if pd.isna(timestamp):
                raise ValueError("Missing page timestamp")
            timing = page.get("pageTimings", {})
            rows.append(
                {
                    "page_id": page["id"],
                    "title": None
                    if policy and policy.redact_page_titles
                    else page.get("title"),
                    "started_at": timestamp,
                    "on_content_load_ms": number(timing.get("onContentLoad")),
                    "on_load_ms": number(timing.get("onLoad")),
                }
            )
            seen.add(page["id"])
        except (ValueError, TypeError, KeyError) as error:
            if mode == "strict":
                raise ValueError(f"Invalid HAR page {index}") from error
            issues.append(
                {
                    "request_id": None,
                    "severity": "error",
                    "code": "invalid_page",
                    "field": f"log.pages.{index}",
                    "message": "Page fields are invalid or duplicated.",
                }
            )
    result = pd.DataFrame(rows, columns=PAGE_COLUMNS)
    result["started_at"] = pd.to_datetime(result["started_at"], utc=True)
    return result, issues


def concurrency(frame: pd.DataFrame) -> pd.DataFrame:
    known = frame.loc[frame["duration_ms"].gt(0)]
    if known.empty:
        return pd.DataFrame(columns=CONCURRENCY_COLUMNS)
    starts = pd.DataFrame({"time_ms": known["start_ms"], "change": 1})
    ends = pd.DataFrame(
        {
            "time_ms": known["start_ms"] + known["duration_ms"],
            "change": -1,
        }
    )
    events = (
        pd.concat([starts, ends], ignore_index=True).groupby("time_ms")["change"].sum()
    )
    # Intervals are [start, end); simultaneous starts/ends are processed together.
    return events.cumsum().rename("active_requests").reset_index()


def validate_window(window_ms: float) -> None:
    if (
        isinstance(window_ms, bool)
        or not isinstance(window_ms, (int, float))
        or not math.isfinite(window_ms)
        or window_ms < 0
    ):
        raise ValueError("window_ms must be finite and nonnegative")


def patterns(
    frame: pd.DataFrame,
    context: dict[int, dict[str, Any]],
    window_ms: float,
) -> pd.DataFrame:
    validate_window(window_ms)
    previous: dict[str, Any] = {}
    rows = []
    for row in frame.sort_values("start_ms", kind="stable").itertuples():
        fingerprint = context[row.request_id]["fingerprint"]
        prior = previous.get(fingerprint)
        if prior is not None and row.start_ms - prior.start_ms <= window_ms:
            gap = row.start_ms - (prior.start_ms + prior.duration_ms)
            if pd.notna(gap) and gap < 0:
                pattern = "overlapping_duplicate"
            elif pd.notna(gap) and (prior.status == 0 or prior.status >= 400):
                pattern = "possible_retry"
            else:
                pattern = "repeated_request"
            rows.append(
                {
                    "previous_request_id": prior.request_id,
                    "request_id": row.request_id,
                    "pattern": pattern,
                    "gap_ms": gap,
                    "previous_status": prior.status,
                    "inferred": True,
                    "evidence": "Same method, URL and postData within the window.",
                }
            )
        previous[fingerprint] = row
    return pd.DataFrame(rows, columns=PATTERN_COLUMNS)


def dependencies(
    frame: pd.DataFrame,
    context: dict[int, dict[str, Any]],
) -> pd.DataFrame:
    rows = []
    ordered = list(frame.sort_values("start_ms", kind="stable").itertuples())
    seen: dict[str, list[Any]] = {}
    pending_redirects: dict[str, list[Any]] = {}
    for row in ordered:
        details = context[row.request_id]
        initiator_url = details.get("initiator_url")
        candidates = seen.get(initiator_url, [])
        if candidates:
            rows.append(
                {
                    "parent_request_id": candidates[-1].request_id,
                    "request_id": row.request_id,
                    "relationship": "initiator",
                    "inferred": True,
                    "evidence": "Preceding URL matches the browser initiator URL.",
                }
            )
        redirects = [
            candidate
            for candidate in pending_redirects.get(details["url"], [])
            if pd.notna(candidate.duration_ms)
            and candidate.start_ms + candidate.duration_ms <= row.start_ms + 1
        ]
        if redirects:
            rows.append(
                {
                    "parent_request_id": redirects[-1].request_id,
                    "request_id": row.request_id,
                    "relationship": "redirect",
                    "inferred": True,
                    "evidence": "URL matches a redirect target; no request-ID link.",
                }
            )
            pending_redirects[details["url"]].remove(redirects[-1])
        seen.setdefault(details["url"], []).append(row)
        if (
            300 <= row.status <= 399
            and row.status != 304
            and details.get("redirect_url")
        ):
            pending_redirects.setdefault(details["redirect_url"], []).append(row)
    return pd.DataFrame(rows, columns=DEPENDENCY_COLUMNS)


def journeys(frame: pd.DataFrame, pages: pd.DataFrame) -> pd.DataFrame:
    groups = {
        None if pd.isna(key) else key: subset
        for key, subset in frame.groupby("page_id", dropna=False, sort=False)
    }
    definitions = {row.page_id: row for row in pages.itertuples()}
    keys = list(dict.fromkeys([*definitions, *groups]))
    rows = []
    for key in keys:
        subset = groups.get(key, frame.iloc[:0])
        page = definitions.get(key)
        start = page.started_at if page else subset["started_at"].min()
        end = subset["started_at"] + pd.to_timedelta(subset["duration_ms"], unit="ms")
        intervals = concurrency(subset)
        rows.append(
            {
                "page_id": key,
                "request_count": len(subset),
                "first_request_delay_ms": (
                    subset["started_at"].min() - start
                ).total_seconds()
                * 1000
                if len(subset)
                else math.nan,
                "wall_time_ms": (end.max() - start).total_seconds() * 1000
                if end.notna().any()
                else 0.0
                if subset.empty
                else math.nan,
                "duration_count": subset["duration_ms"].count(),
                "duration_coverage": subset["duration_ms"].notna().mean()
                if len(subset)
                else math.nan,
                "peak_concurrency": intervals["active_requests"].max()
                if len(intervals)
                else 0
                if subset.empty or subset["duration_ms"].notna().any()
                else math.nan,
                "on_content_load_ms": page.on_content_load_ms if page else math.nan,
                "on_load_ms": page.on_load_ms if page else math.nan,
            }
        )
    return pd.DataFrame(rows, columns=JOURNEY_COLUMNS)
