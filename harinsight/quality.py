"""HAR loading and value-free validation diagnostics."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from os import PathLike
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pandas as pd

HarSource = str | PathLike[str] | Mapping[str, Any]
ISSUE_COLUMNS = ("request_id", "severity", "code", "field", "message")
REJECTED_COLUMNS = ("request_id", "code", "message")
MEASUREMENTS = {
    "duration_ms": "time",
    "request_headers_bytes": "request.headersSize",
    "request_body_bytes": "request.bodySize",
    "response_headers_bytes": "response.headersSize",
    "response_body_bytes": "response.bodySize",
    "decoded_body_bytes": "response.content.size",
    **{
        f"{phase}_ms": f"timings.{phase}"
        for phase in (
            "blocked",
            "dns",
            "connect",
            "send",
            "wait",
            "receive",
            "ssl",
        )
    },
}


def number(value: Any, *, signed: bool = False) -> float:
    if value is None or (value == -1 and not isinstance(value, bool) and not signed):
        return math.nan
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or (value < 0 and not signed)
    ):
        raise ValueError(
            "HAR measurement must be finite, nonnegative, or the -1 sentinel"
        )
    return float(value)


def load_har(source: HarSource) -> Mapping[str, Any]:
    if isinstance(source, Mapping):
        data = source
    elif isinstance(source, PathLike):
        with Path(source).open(encoding="utf-8-sig") as handle:
            data = json.load(handle)
    elif isinstance(source, str):
        if source.lstrip("\ufeff \t\r\n").startswith("{"):
            data = json.loads(source.lstrip("\ufeff"))
        else:
            with Path(source).open(encoding="utf-8-sig") as handle:
                data = json.load(handle)
    else:
        raise TypeError("source must be a HAR path, JSON string, or mapping")
    if not isinstance(data, Mapping) or not isinstance(data.get("log"), Mapping):
        raise ValueError("HAR must contain a 'log' object")
    if not isinstance(data["log"].get("entries"), list):
        raise ValueError("HAR log must contain an 'entries' list")
    return data


def header_values(message: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for header in message.get("headers", []):
        name, value = header["name"].lower(), header["value"]
        result[name] = f"{result[name]}, {value}" if name in result else value
    return result


def validate_entry(entry: Any) -> None:
    if not isinstance(entry, Mapping):
        raise ValueError("Entry must be an object")
    for name in ("request", "response"):
        if not isinstance(entry.get(name), Mapping):
            raise ValueError(f"{name} must be an object")
        headers = entry[name].get("headers", [])
        if not isinstance(headers, list) or any(
            not isinstance(header, Mapping)
            or not isinstance(header.get("name"), str)
            or not isinstance(header.get("value"), str)
            for header in headers
        ):
            raise ValueError(f"{name}.headers must contain string name/value pairs")
    request, response = entry["request"], entry["response"]
    if not isinstance(request.get("url"), str) or not urlsplit(request["url"]).scheme:
        raise ValueError("request.url must be an absolute URL")
    if not isinstance(request.get("method"), str) or not request["method"].strip():
        raise ValueError("request.method must be a nonempty string")
    if not isinstance(entry.get("startedDateTime"), str):
        raise ValueError("startedDateTime must be a string")
    status = response.get("status")
    if (
        isinstance(status, bool)
        or not isinstance(status, (int, float))
        or not math.isfinite(status)
        or int(status) != status
        or not (status == 0 or 100 <= status <= 599)
    ):
        raise ValueError("response.status must be 0 or an HTTP status from 100 to 599")
    for value, name in (
        (entry.get("timings", {}), "timings"),
        (response.get("content", {}), "response.content"),
        (request.get("postData", {}), "request.postData"),
    ):
        if not isinstance(value, Mapping):
            raise ValueError(f"{name} must be an object")
    for value, name in (
        (entry.get("pageref"), "pageref"),
        (entry.get("_resourceType"), "_resourceType"),
        (response.get("redirectURL"), "response.redirectURL"),
        (response.get("content", {}).get("mimeType"), "response.content.mimeType"),
        (request.get("postData", {}).get("text"), "request.postData.text"),
    ):
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{name} must be a string when supplied")


def audit_entry(
    entry: Mapping[str, Any], row: Mapping[str, Any]
) -> list[dict[str, Any]]:
    issues = []

    def issue(code: str, field: str, message: str) -> None:
        issues.append(
            {
                "request_id": row["request_id"],
                "severity": "warning",
                "code": code,
                "field": field,
                "message": message,
            }
        )

    for column, field in MEASUREMENTS.items():
        if pd.isna(row[column]):
            value: Any = entry
            for part in field.split("."):
                value = value.get(part) if isinstance(value, Mapping) else None
            issue(
                "unknown_measurement" if value == -1 else "missing_measurement",
                field,
                "Measurement is unavailable; aggregates may be partial.",
            )
    connect, ssl = row["connect_ms"], row["ssl_ms"]
    if pd.notna(connect) and pd.notna(ssl) and ssl > connect:
        issue(
            "ssl_exceeds_connect",
            "timings.ssl",
            "SSL exceeds its containing connect phase.",
        )
    phases = [
        row[f"{name}_ms"]
        for name in ("blocked", "dns", "connect", "send", "wait", "receive")
    ]
    duration = row["duration_ms"]
    if all(pd.notna(value) for value in phases) and pd.notna(duration):
        if abs(sum(phases) - duration) > max(1.0, duration * 0.01):
            issue(
                "timing_sum_mismatch",
                "timings",
                "Known additive phases disagree with duration.",
            )
    saved, decoded = row["compression_saved_bytes"], row["decoded_body_bytes"]
    if pd.notna(saved) and pd.notna(decoded) and saved > decoded:
        issue(
            "invalid_compression_sizes",
            "response.content.compression",
            "Encoded body size would be negative.",
        )
    for name in ("_fromCache", "_fromDiskCache", "_fromMemoryCache"):
        for message in (entry, entry["response"]):
            if name in message and not isinstance(message[name], bool):
                issue(
                    "invalid_browser_cache_flag",
                    name,
                    "Unsupported cache flag is not cache-hit evidence.",
                )
    return issues


def quality_counts(issues: pd.DataFrame) -> pd.DataFrame:
    columns = ["severity", "code", "field", "count"]
    if issues.empty:
        return pd.DataFrame(columns=columns)
    return (
        issues.groupby(["severity", "code", "field"], dropna=False, sort=False)
        .size()
        .reset_index(name="count")
    )
