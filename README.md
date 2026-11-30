# harinsight

`harinsight` turns HAR captures into pandas DataFrames for local HTTP traffic
analysis. Requests are never replayed. Python 3.10+ is required.

## Get started

From the project directory:

```powershell
python -m pip install -e .
```

After publication, install with `python -m pip install harinsight` instead.
Optional extras add charts (`harinsight[plot]`) and Parquet exports
(`harinsight[parquet]`); combine them as `harinsight[plot,parquet]`.
See [setup](docs/setup.md) for local installs and the copyable-folder workflow.

```python
from harinsight import HarAnalyzer, RedactionPolicy

har = HarAnalyzer(
    r"C:\captures\session.har",
    redaction=RedactionPolicy(),
)
# Also accepts a decoded HAR dictionary or a JSON string.
requests = har.requests()
summary = har.summary()
endpoints = har.endpoints()
statistics = har.statistics(group_by="endpoint")

print(summary.to_string(index=False))
requests.to_csv("requests.csv", index=False)
```

Durations are milliseconds; sizes are bytes. Missing measurements remain unknown,
not zero. Check `har.quality_report()` and measurement coverage before interpreting
totals. HARs can contain credentials and personal data: redaction minimizes data,
but does **not** anonymize it. Inspect reports before sharing.

## Documentation

| Guide | Contents |
| --- | --- |
| [Setup](docs/setup.md) | Requirements, installation, optional dependencies, copied-folder usage |
| [Analysis](docs/analysis.md) | Every single-capture report, grouping, timings, compression, caching, journeys and diagnostics |
| [Plotting](docs/plotting.md) | Request charts, waterfalls, endpoint rankings, selecting requests, custom axes and saving figures |
| [Batches and comparisons](docs/batches.md) | Capture metadata, provenance, endpoint normalization, OpenAPI rules and regression thresholds |
| [Privacy and enrichment](docs/privacy.md) | Redaction settings, allowlisted headers/query/payload fields and trace correlation |
| [Exports](docs/exports.md) | CSV, Parquet bundles, table selection, schemas and integrity checks |
| [Development and publishing](docs/development.md) | Tests, linting, package builds, TestPyPI and PyPI releases |

## License

Apache License 2.0. See [LICENSE](LICENSE).
