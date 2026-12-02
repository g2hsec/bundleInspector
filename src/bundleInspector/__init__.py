"""
BundleInspector - JavaScript Security Analysis Tool

Extract hidden APIs, domains, secrets, feature flags, and debug endpoints
from JavaScript files through static and dynamic analysis.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

__version__ = "0.1.0"
__author__ = "BundleInspector Team"

if TYPE_CHECKING:
    from bundleInspector.config import AuthConfig, Config, ScopeConfig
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


def __getattr__(name: str) -> Any:
    # Package import also precedes the bounded launcher. Model/config imports
    # belong to their actual consumer, after its process boundary is established.
    if name == "BundleInspector":
        module = "bundleInspector.core.orchestrator"
    elif name in ("AuthConfig", "Config", "ScopeConfig"):
        module = "bundleInspector.config"
    elif name in __all__:
        module = "bundleInspector.storage.models"
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))

__all__ = [
    # Main
    "BundleInspector",
    "Config",
    "ScopeConfig",
    "AuthConfig",
    # Models
    "JSAsset",
    "Finding",
    "Evidence",
    "Correlation",
    "Cluster",
    "Report",
    # Enums
    "Severity",
    "Confidence",
    "Category",
    "RiskTier",
]
