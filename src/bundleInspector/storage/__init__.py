"""Storage module - data models and persistence."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bundleInspector.storage.artifact_store import ArtifactStore
    from bundleInspector.storage.finding_store import FindingStore
    from bundleInspector.storage.models import (
        Category,
        Cluster,
        Confidence,
        Correlation,
        Evidence,
        Finding,
        JSAsset,
        Report,
        RiskTier,
        Severity,
    )

__all__ = [
    "JSAsset",
    "Finding",
    "Evidence",
    "Correlation",
    "Cluster",
    "Report",
    "Severity",
    "Confidence",
    "Category",
    "RiskTier",
    "ArtifactStore",
    "FindingStore",
]


def __getattr__(name: str) -> Any:
    if name == "ArtifactStore":
        module = "bundleInspector.storage.artifact_store"
    elif name == "FindingStore":
        module = "bundleInspector.storage.finding_store"
    elif name in __all__:
        module = "bundleInspector.storage.models"
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
