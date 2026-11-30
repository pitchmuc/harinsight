# Setup

[Back to overview](../README.md)

## Requirements and installation

Python 3.10+ and pandas 2+ are required. Analysis runs in memory on your machine; it does not replay requests or fetch API schemas.

For a local checkout, run from the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

Enable the optional features you need:

```powershell
python -m pip install -e ".[plot,parquet]"
```

After publication, install from PyPI instead:

```powershell
python -m pip install harinsight
# Or include optional charts and analytical exports:
python -m pip install "harinsight[plot,parquet]"
```

| Extra | Dependency | Used for |
| --- | --- | --- |
| `plot` | Matplotlib 3.7+ | `HarAnalyzer.plot_request()`, `plot_waterfall()`, `plot_endpoints()` |
| `parquet` | PyArrow 14+ | `HarBatch.export_parquet()` and `read_parquet_bundle()` |
| `dev` | pytest, Ruff, Matplotlib, PyArrow | Tests and linting |
| `publish` | build, Twine | Building and validating release artifacts |

Core DataFrame analysis requires neither Matplotlib nor PyArrow. Both the distribution name and the Python import are `harinsight`.

## Choosing a workflow

- Start with [analysis](analysis.md) for one HAR, individual requests and reports.
- Use [plotting](plotting.md) to visualize a single capture.
- Use [batches and comparisons](batches.md) for multiple runs, metadata and
  before/after comparisons.
- Configure [privacy and enrichment](privacy.md) before exporting or sharing
  results. `HarAnalyzer` does not enable redaction by default; `HarBatch` does.
- See [development](development.md) for contributor checks and release commands.
