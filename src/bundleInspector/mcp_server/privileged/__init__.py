"""Default-off passive and host-mediated collaboration MCP services."""

from __future__ import annotations

from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationCursorError,
    CollaborationMCPService,
    CollaborationOutputBudgetExceeded,
    CollaborationServiceUnavailable,
)
from bundleInspector.mcp_server.privileged.grant import GrantError, GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedAnalysisProjector,
    PrivilegedCursorError,
    PrivilegedProjectionError,
)
from bundleInspector.mcp_server.privileged.runtime import (
    PrivilegedRuntime,
    load_privileged_runtime,
    load_privileged_service,
)
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    AuditEvent,
    AuditSink,
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
    RecordingAuditSink,
    ReportLoader,
    RevisionConflict,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    CollaborationAnalysisConfig,
    StartupAnalysisConfig,
    StartupConfigError,
)

__all__ = [
    "AuditError",
    "AuditEvent",
    "AuditSink",
    "CollaborationAnalysisConfig",
    "CollaborationCursorError",
    "CollaborationMCPService",
    "CollaborationOutputBudgetExceeded",
    "CollaborationServiceUnavailable",
    "GrantError",
    "GrantTier",
    "PassiveAnalysisBinding",
    "PassiveMCPService",
    "PassiveResourceUnavailable",
    "PrivilegedAnalysisProjector",
    "PrivilegedCursorError",
    "PrivilegedGrant",
    "PrivilegedProjectionError",
    "PrivilegedRuntime",
    "RecordingAuditSink",
    "ReportLoader",
    "RevisionConflict",
    "StartupAnalysisConfig",
    "StartupConfigError",
    "load_privileged_runtime",
    "load_privileged_service",
]
