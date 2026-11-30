# Development and publishing

[Back to overview](../README.md) | [Setup](setup.md)

## Development setup and checks

The package uses a flat, copyable layout. An editable install is optional for local imports and convenient for installing development dependencies.\
Run from the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,publish]"
python -m pytest
python -m ruff check harinsight tests
python -m ruff format --check harinsight tests
```

`dev` includes plotting and Parquet dependencies so optional functionality is covered during development. `publish` adds build and Twine. Documentation lives in `docs` and is included in source distributions.

## Historical draft

The original draft was a starting point, not the published API. It assumed a nonempty capture and Chrome-only `_transferSize`/`_resourceType` fields; timing rows depended on JSON key order, timestamps accepted only one format, and size arithmetic could include unknown `-1` values. Summary averages had inconsistent denominators and broad exception handlers hid errors.

The package uses named timing fields, UTC timestamps, explicit unknown values and entry-indexed validation errors instead. Its snake_case API does not replace `draft.reader`. The draft script is not part of the published package.

## Publishing to PyPI

Confirm that you own or can register `harinsight` on PyPI and TestPyPI. Local validation cannot guarantee project-name availability or account access.

Set the release version in `harinsight\__init__.py`; the build reads it automatically. PyPI versions cannot be overwritten. Run the development checks above, then build and validate both distributions:

```powershell
python -m build
python -m twine check --strict .\dist\harinsight-0.2.0-py3-none-any.whl .\dist\harinsight-0.2.0.tar.gz
```

Use the filenames for your release version; do not upload old artifacts. \
Optionally upload the same artifacts to TestPyPI first:

```powershell
python -m twine upload --repository testpypi .\dist\harinsight-0.2.0-py3-none-any.whl .\dist\harinsight-0.2.0.tar.gz
```

To test TestPyPI safely in a separate virtual environment, install dependencies
from PyPI first, then install only this package from TestPyPI:

```powershell
python -m pip install pandas matplotlib pyarrow
python -m pip install --index-url https://test.pypi.org/simple/ --no-deps harinsight==0.2.0
python -c "from harinsight import HarAnalyzer, __version__; print(__version__)"
```

Finally upload to production PyPI:

```powershell
python -m twine upload --repository pypi .\dist\harinsight-0.2.0-py3-none-any.whl .\dist\harinsight-0.2.0.tar.gz
```

Twine prompts for authentication: use `__token__` as the username and the appropriate PyPI/TestPyPI API token as the password. Do not commit tokens or put them in these commands. These instructions do not publish anything automatically.
