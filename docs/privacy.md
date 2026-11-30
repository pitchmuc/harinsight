# Privacy and enrichment

[Back to overview](../README.md) | [Analysis](analysis.md) | [Batches](batches.md)

## Defaults and limits

HAR captures can contain credentials, cookies and personal data. Analysis runs locally without replaying requests, but URLs and selected fields appear in reports, charts and exports.

`HarBatch` enables `RedactionPolicy()` by default. `HarAnalyzer` retains raw-report behavior unless you pass a policy explicitly:

```python
from harinsight import HarAnalyzer, RedactionPolicy

har = HarAnalyzer(
    r"C:\captures\session.har",
    redaction=RedactionPolicy(),
)
```

The default policy removes URL userinfo/fragments, drops unapproved query fields, redacts non-HTTP URL contents, suppresses ETags and page titles, and does not extract full headers, cookies or bodies. This minimizes report data; it does not sanitize the source HAR file or make the process safe for arbitrary sensitive input.

Paths, hosts, caller-approved fields and capture metadata can still identify people. This is **data minimization, not anonymization**. Inspect outputs before sharing them. Source/configuration digests are identifiers, not anonymization guarantees. Request fingerprints and link identities stay private and are not exported.

## `RedactionPolicy()`

```python
policy = RedactionPolicy(
    allowed_query_parameters=("operation",),
    path_redactions=((r"/users/\d+", "/users/{id}"),),
    redact_page_titles=True,
    include_etags=False,
)
```

| Field | Default | Effect |
| --- | --- | --- |
| `allowed_query_parameters` | `()` | Preserve only these query fields in report URLs |
| `path_redactions` | `()` | Apply ordered regex substitutions to URL paths |
| `redact_page_titles` | `True` | Suppress recorded page titles |
| `include_etags` | `False` | Suppress ETag values |

Unlike endpoint normalization rules, path redactions use regex substitution, not a required full-path match. Configure them for identifying path segments.\
Retaining titles or ETags is an explicit choice that may expose identifiers.

`policy.url(value)` returns a sanitized URL string. `policy.row(row)` returns a copy of a request row with sanitized URL-derived fields and the configured ETag handling; analyzer integration also sanitizes normalized endpoints and pages.\
Prefer passing the policy to the analyzer/batch rather than manually sanitizing individual reports.

## `EnrichmentConfig()`

Enrichment is opt-in. The default configuration extracts no selected query,header or payload fields:

```python
from harinsight import EnrichmentConfig

enrichment = EnrichmentConfig(
    query_parameters=("operation",),
    request_headers=("content-type",),
    response_headers=("server-timing", "x-cache"),
    payload_fields=("event.type",),
    response_payload_fields=("result.code",),
    operation_field="event.type",
    trace_context=True,
    correlation_header="x-request-id",
)
har = HarAnalyzer(
    r"C:\captures\session.har",
    redaction=policy,
    enrichment=enrichment,
)
```

| Field | Default | Result |
| --- | --- | --- |
| `query_parameters` | `()` | Selected values in `query_parameters_json` |
| `request_headers` | `()` | Selected headers in `request_headers_json` |
| `response_headers` | `()` | Selected headers in `response_headers_json` |
| `payload_fields` | `()` | Selected request JSON scalars in `payload_fields_json` |
| `response_payload_fields` | `()` | Selected response JSON scalars in `response_payload_fields_json` |
| `operation_field` | `None` | Promote one selected request payload field to `operation` for grouping |
| `trace_context` | `False` | Extract valid traceparent `trace_id` and `span_id` |
| `correlation_header` | `None` | Extract `correlation_id` from the selected header |

Allowlists must be sequences of nonempty field names, not a single string.\
Known secret fields (including authorization, cookie, tokens and passwords) cannot be allowlisted. Enriched query fields and endpoint query dimensions must also be approved by the redaction policy when it is enabled. Selected URL-bearing headers such as Referer and Location are sanitized before extraction.

Payload paths are dot-separated JSON object paths. Only selected scalar values are exported, not whole objects or arrays. `operation_field` must also appear in `payload_fields`. JSON response content may be plain text or HAR Base64-encoded text. Missing/invalid requested payload fields produce diagnostics; absent selected headers or query parameters are omitted from their JSON mappings.\
Review `quality_report()` and the extracted fields rather than assuming successful extraction.

Correlation IDs use the chosen request header, falling back to the response.\
Trace/correlation IDs can be joined to backend telemetry, but the HAR itself is not a backend trace. Treat these IDs as potentially identifying data.

## Validation is separate from redaction

`validation="strict"` raises an indexed error for malformed entries.\
`validation="report"` quarantines malformed entries and reports invalid pages.\
Missing measurements stay unknown; invalid files/log roots and I/O failures still raise.

Diagnostics contain request IDs, severity, codes, field names and generic messages, never raw rejected entries, header values or payload contents.\
Validation does not anonymize valid data. See[analysis diagnostics](analysis.md#validation-diagnostics) for the report APIs.

Unredacted batch Parquet export additionally requires `allow_unredacted=True`; this is an acknowledgement, not sanitization.\
See [exports](exports.md).
