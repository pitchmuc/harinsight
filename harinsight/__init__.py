"""DataFrame-based HTTP Archive analysis."""

from .analysis import HarAnalyzer
from .batch import Capture, CaptureMetadata, HarBatch
from .comparison import RegressionThreshold
from .export import read_parquet_bundle
from .normalization import EndpointNormalizer, EndpointRule
from .privacy import EnrichmentConfig, RedactionPolicy

__version__ = "0.2.0"
__all__ = [
    "HarAnalyzer",
    "HarBatch",
    "Capture",
    "CaptureMetadata",
    "RedactionPolicy",
    "EnrichmentConfig",
    "EndpointNormalizer",
    "EndpointRule",
    "RegressionThreshold",
    "read_parquet_bundle",
    "__version__",
]
