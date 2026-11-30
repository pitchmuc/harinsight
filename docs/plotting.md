# Plotting

[Back to overview](../README.md) | [Analysis](analysis.md) | [Setup](setup.md)

## Setup and common behavior

Install the plotting extra from a local checkout:

```powershell
python -m pip install -e ".[plot]"
```

For a published package, use `python -m pip install "harinsight[plot]"`.
For a copied package folder, install `matplotlib>=3.7` directly.

```python
import matplotlib.pyplot as plt

from harinsight import HarAnalyzer, RedactionPolicy

har = HarAnalyzer(
    r"C:\captures\session.har",
    redaction=RedactionPolicy(),
)
```

All three plotting methods belong to `HarAnalyzer`, return a Matplotlib `Axes`,accept an existing axes through `ax=`, and never call `show()` automatically.\
Without `ax`, each creates its own figure with height based on the number of rows.\
`HarBatch` has no built-in plotting methods; analyze a capture individually or plot its report DataFrames with pandas/Matplotlib.

Chart labels include endpoint paths, which can still contain identifying data after default redaction. Configure path redactions and inspect charts before sharing; see [privacy](privacy.md).

## `plot_request(request_id, *, ax=None)`

Plots a single request using the waterfall renderer. Select by the stable
`request_id`, not the row's position after sorting/filtering.

```python
requests = har.requests()
known = requests.dropna(subset=["duration_ms"])
if not known.empty:
    request_id = int(known.nlargest(1, "duration_ms").iloc[0]["request_id"])
    ax = har.plot_request(request_id)
    ax.figure.savefig("request.png", bbox_inches="tight")
    plt.close(ax.figure)
```

The request retains its offset from the capture's first retained request; the x-axis is not reset to zero for the selection. An unavailable ID raises `ValueError`, including IDs quarantined during report-mode validation.

## `plot_waterfall(request_ids=None, *, ax=None)`

With no selection, plots every retained request, sorted by start time (stable for equal timestamps). Pass a nonempty sequence of existing Python integer request IDs to narrow the chart. Booleans and unavailable IDs are rejected.

```python
requests = har.requests()
request_ids = (
    requests.sort_values("duration_ms", ascending=False)
    .head(10)["request_id"]
    .tolist()
)
if request_ids:
    ax = har.plot_waterfall(request_ids=request_ids)
    ax.figure.savefig("waterfall.png", dpi=150, bbox_inches="tight")
    plt.close(ax.figure)
```

Selecting the slowest requests controls inclusion, not display order: the chart still sorts them by capture start time. Selecting a bounded subset also keeps large captures readable. An empty capture or an explicitly empty selection raises `ValueError`.

### Reading a waterfall

The outline is reported total duration. Colored bars stack known phases in this order: blocked, DNS, connect, send, wait, receive. SSL is included in connect and is not stacked again. The y-axis labels show request ID, HTTP method and endpoint; the x-axis is milliseconds since the first retained request in the capture.

Unknown phases have no inferred width. When phases are missing, their actual positions cannot be fully reconstructed: colored bars show known measurements, not a complete timeline. A missing duration has no outline. A mismatch between the outline and colored widths should not be interpreted as measured idle time.\
Check [`timings()` and diagnostics](analysis.md) for the underlying evidence.

## `plot_endpoints(*, top=20, ax=None)`

Ranks original method/endpoint groups by descending **mean request duration**, then displays up to `top` horizontal bars. It does not rank by total time, p95, request volume or normalized route.

```python
ax = har.plot_endpoints(top=10)
ax.figure.savefig("endpoints.png", bbox_inches="tight")
plt.close(ax.figure)
```

`top` must be a positive Python integer, not a boolean. Endpoints with entirely unknown durations are excluded. If there are no known endpoint durations, the method raises `ValueError`. Methods remain separate, and query strings do not distinguish endpoints.

## Custom axes and interactive display

Supply separate axes to combine charts in one figure:

```python
fig, axes = plt.subplots(1, 2, figsize=(18, 6), layout="constrained")
har.plot_waterfall(ax=axes[0])
har.plot_endpoints(top=10, ax=axes[1])
axes[0].set_title("Capture timeline")
axes[1].set_title("Slowest endpoints by mean duration")
fig.savefig("overview.png", dpi=150, bbox_inches="tight")
plt.show()
plt.close(fig)
```

This example requires a nonempty capture with known durations. You control titles, figure size, styling and output format through Matplotlib. Use `plt.show()` only when interactive display is wanted; close finished figures in loops.

## Headless scripts

Select a noninteractive backend before importing `pyplot` or calling any plotting
method:

```python
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from harinsight import HarAnalyzer, RedactionPolicy

har = HarAnalyzer(
    r"C:\captures\session.har",
    redaction=RedactionPolicy(),
)
ax = har.plot_endpoints(top=10)
ax.figure.savefig("endpoints.png", bbox_inches="tight")
plt.close(ax.figure)
```

Only saving is necessary in a headless environment; do not call `show()`.
