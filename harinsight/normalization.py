"""User-supplied endpoint rules; route identities are never guessed."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


@dataclass(frozen=True)
class EndpointRule:
    pattern: str
    replacement: str
    host: str | None = None
    method: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.pattern, str) or not isinstance(self.replacement, str):
            raise TypeError("Endpoint patterns and replacements must be strings")
        for value in (self.host, self.method):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise TypeError("Endpoint host/method must be nonempty strings or None")
        re.compile(self.pattern).sub(self.replacement, "")


class EndpointNormalizer:
    """First full-path match wins. Origins and HTTP methods stay separate.

    query_dimensions are retained in the operation identity only when approved
    by the redaction policy. The original (possibly redacted) endpoint remains.
    """

    def __init__(
        self,
        rules: Sequence[EndpointRule] = (),
        *,
        query_dimensions: Sequence[str] = (),
    ) -> None:
        self.rules = tuple(rules)
        if any(not isinstance(rule, EndpointRule) for rule in self.rules):
            raise TypeError("rules must contain EndpointRule objects")
        if (
            isinstance(query_dimensions, str)
            or not isinstance(query_dimensions, Sequence)
            or any(not isinstance(name, str) or not name for name in query_dimensions)
        ):
            raise TypeError("query_dimensions must be a sequence of field names")
        self.query_dimensions = tuple(query_dimensions)

    def normalize(self, url: str, method: str) -> tuple[str, str | None]:
        parts = urlsplit(url)
        path, matched = parts.path or "/", None
        for rule in self.rules:
            if rule.host and rule.host.lower() != (parts.hostname or "").lower():
                continue
            if rule.method and rule.method.upper() != method.upper():
                continue
            if re.fullmatch(rule.pattern, path):
                path = re.sub(rule.pattern, rule.replacement, path)
                matched = rule.replacement
                break
        query = sorted(
            (name, value)
            for name, value in parse_qsl(parts.query, keep_blank_values=True)
            if name in self.query_dimensions
        )
        return urlunsplit(
            (
                parts.scheme.lower(),
                parts.netloc.rsplit("@", 1)[-1].lower(),
                path,
                urlencode(query),
                "",
            )
        ), matched

    @classmethod
    def from_openapi(
        cls,
        spec: Mapping[str, Any],
        *,
        host: str | None = None,
        base_path: str = "",
        query_dimensions: Sequence[str] = (),
    ) -> EndpointNormalizer:
        """Read inline OpenAPI paths; no fetching or external $ref resolution.

        Supply host/base_path explicitly (including any server URL path prefix).
        Literal routes take precedence over parameterized routes.
        """
        paths = spec.get("paths")
        if not isinstance(paths, Mapping):
            raise ValueError("OpenAPI specification must have a paths object")
        rules = []
        verbs = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
        for path, operations in sorted(
            paths.items(), key=lambda item: item[0].count("{")
        ):
            if (
                not isinstance(path, str)
                or not path.startswith("/")
                or not isinstance(operations, Mapping)
            ):
                raise ValueError("Invalid OpenAPI path definition")
            template = base_path.rstrip("/") + path
            tokens = re.split(r"(\{[^{}]+\})", template)
            pattern = "".join(
                "[^/]+" if token.startswith("{") else re.escape(token)
                for token in tokens
            )
            for method in operations:
                if method.lower() in verbs:
                    rules.append(EndpointRule(pattern, template, host, method.upper()))
        return cls(rules, query_dimensions=query_dimensions)
