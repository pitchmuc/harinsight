"""Explicit allowlists for enrichment and safe report URLs."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .quality import header_values

_SECRET_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "api_key",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "session",
        "sessionid",
        "session_id",
    }
)


def _check_allowlist(names: tuple[str, ...]) -> None:
    if isinstance(names, str) or not isinstance(names, Sequence):
        raise TypeError("Allowlists must be sequences of field names, not strings")
    for name in names:
        if not isinstance(name, str) or not name:
            raise ValueError("Allowlist names must be nonempty strings")
        if any(part.lower() in _SECRET_NAMES for part in name.split(".")):
            raise ValueError("Secret fields cannot be allowlisted")


@dataclass(frozen=True)
class RedactionPolicy:
    """Drop all unapproved query fields, fragments, userinfo and page titles.

    Paths are retained unless path_redactions is supplied. This is data
    minimization, not an anonymization guarantee. Capture labels are caller data.
    """

    allowed_query_parameters: tuple[str, ...] = ()
    path_redactions: tuple[tuple[str, str], ...] = ()
    redact_page_titles: bool = True
    include_etags: bool = False

    def __post_init__(self) -> None:
        _check_allowlist(self.allowed_query_parameters)
        if not isinstance(self.redact_page_titles, bool) or not isinstance(
            self.include_etags, bool
        ):
            raise TypeError("Redaction switches must be booleans")
        for pattern, replacement in self.path_redactions:
            re.compile(pattern)
            if not isinstance(replacement, str):
                raise ValueError("Path replacements must be strings")

    def url(self, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme and parts.scheme.lower() not in ("http", "https"):
            return urlunsplit((parts.scheme, "", "redacted", "", ""))
        path = parts.path
        for pattern, replacement in self.path_redactions:
            path = re.sub(pattern, replacement, path)
        query = [
            (name, value)
            for name, value in parse_qsl(parts.query, keep_blank_values=True)
            if name in self.allowed_query_parameters
            and name.lower() not in _SECRET_NAMES
        ]
        return urlunsplit(
            (
                parts.scheme,
                parts.netloc.rsplit("@", 1)[-1],
                path,
                urlencode(query),
                "",
            )
        )

    def row(self, row: dict[str, Any]) -> dict[str, Any]:
        result = dict(row)
        result["url"] = self.url(result["url"])
        parts = urlsplit(result["url"])
        result["host"] = parts.hostname or ""
        result["path"] = parts.path or "/"
        result["endpoint"] = urlunsplit(
            (
                parts.scheme.lower(),
                parts.netloc.lower(),
                parts.path or "/",
                "",
                "",
            )
        )
        if not self.include_etags:
            result["etag"] = None
        return result


@dataclass(frozen=True)
class EnrichmentConfig:
    """Opt-in extraction only; raw headers, cookies and bodies are never retained."""

    query_parameters: tuple[str, ...] = ()
    request_headers: tuple[str, ...] = ()
    response_headers: tuple[str, ...] = ()
    payload_fields: tuple[str, ...] = ()
    response_payload_fields: tuple[str, ...] = ()
    operation_field: str | None = None
    trace_context: bool = False
    correlation_header: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.trace_context, bool):
            raise TypeError("trace_context must be a boolean")
        for names in (
            self.query_parameters,
            self.request_headers,
            self.response_headers,
            self.payload_fields,
            self.response_payload_fields,
        ):
            _check_allowlist(names)
        if (
            self.operation_field is not None
            and self.operation_field not in self.payload_fields
        ):
            raise ValueError("operation_field must also be in payload_fields")
        if self.correlation_header is not None:
            _check_allowlist((self.correlation_header,))


ENRICHMENT_COLUMNS = (
    "query_parameters_json",
    "request_headers_json",
    "response_headers_json",
    "payload_fields_json",
    "response_payload_fields_json",
    "operation",
    "trace_id",
    "span_id",
    "correlation_id",
)


def _invalid_constant(value: str) -> None:
    raise ValueError("Non-finite constants are not valid JSON")


def _payload_fields(
    text: Any,
    paths: tuple[str, ...],
    field: str,
    issues: list[tuple[str, str]],
    *,
    encoded: bool = False,
) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if text is None:
        issues.append(("missing_payload", field))
        return fields
    try:
        if encoded:
            text = base64.b64decode(text, validate=True)
        body = json.loads(text, parse_constant=_invalid_constant)
    except (ValueError, TypeError, binascii.Error, UnicodeError):
        issues.append(("invalid_json_payload", field))
        return fields
    for path in paths:
        value = body
        for part in path.split("."):
            if not isinstance(value, Mapping) or part not in value:
                issues.append(("missing_payload_field", path))
                break
            value = value[part]
        else:
            if value is None or isinstance(value, (str, int, float, bool)):
                fields[path] = value
            else:
                issues.append(("non_scalar_payload_field", path))
    return fields


def enrich(
    entry: Mapping[str, Any],
    config: EnrichmentConfig | None,
    policy: RedactionPolicy | None,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    result = dict.fromkeys(ENRICHMENT_COLUMNS)
    issues: list[tuple[str, str]] = []
    if config is None:
        return result, issues
    if policy and not set(config.query_parameters).issubset(
        policy.allowed_query_parameters
    ):
        raise ValueError(
            "Enriched query fields must be approved by the redaction policy"
        )
    request, response = entry["request"], entry["response"]
    query: dict[str, list[str]] = {}
    for name, value in parse_qsl(
        urlsplit(request["url"]).query, keep_blank_values=True
    ):
        if name in config.query_parameters:
            query.setdefault(name, []).append(value)
    request_headers = header_values(request)
    response_headers = header_values(response)
    if policy:
        for headers in (request_headers, response_headers):
            for name in ("referer", "referrer", "location", "content-location"):
                if name in headers:
                    headers[name] = policy.url(headers[name])
    result.update(
        {
            "query_parameters_json": json.dumps(query, sort_keys=True),
            "request_headers_json": json.dumps(
                {
                    name.lower(): request_headers[name.lower()]
                    for name in config.request_headers
                    if name.lower() in request_headers
                },
                sort_keys=True,
            ),
            "response_headers_json": json.dumps(
                {
                    name.lower(): response_headers[name.lower()]
                    for name in config.response_headers
                    if name.lower() in response_headers
                },
                sort_keys=True,
            ),
        }
    )
    fields: dict[str, Any] = {}
    if config.payload_fields:
        fields = _payload_fields(
            request.get("postData", {}).get("text"),
            config.payload_fields,
            "request.postData.text",
            issues,
        )
    result["payload_fields_json"] = json.dumps(fields, sort_keys=True, allow_nan=False)
    response_fields = {}
    if config.response_payload_fields:
        content = response.get("content", {})
        response_fields = _payload_fields(
            content.get("text"),
            config.response_payload_fields,
            "response.content.text",
            issues,
            encoded=content.get("encoding") == "base64",
        )
    result["response_payload_fields_json"] = json.dumps(
        response_fields,
        sort_keys=True,
        allow_nan=False,
    )
    if config.operation_field in fields:
        result["operation"] = str(fields[config.operation_field])
    if config.trace_context:
        trace = request_headers.get("traceparent", "")
        match = re.fullmatch(
            r"([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})", trace
        )
        if match and match[1] != "ff" and int(match[2], 16) and int(match[3], 16):
            result["trace_id"], result["span_id"] = match[2], match[3]
        elif trace:
            issues.append(("invalid_traceparent", "request.headers.traceparent"))
    if config.correlation_header:
        result["correlation_id"] = request_headers.get(
            config.correlation_header.lower(),
            response_headers.get(config.correlation_header.lower()),
        )
    return result, issues
