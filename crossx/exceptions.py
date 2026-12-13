from typing import Optional


class CrossXSecurityError(Exception):
    """Base exception for all CrossX Security Gateway violations and fail-closed errors."""
    def __init__(self, message: str, decision: str = "BLOCKED", details: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        self.decision = decision
        self.details = details or {}


class CrossXBlockedError(CrossXSecurityError):
    """Raised when an agent request, prompt, or tool call is blocked by CrossX guardrails."""
    pass


class CrossXRailBlockedError(CrossXBlockedError):
    """Raised when a specific CrossX guardrail stage (input, dialog, retrieval, execution, output) blocks execution."""
    def __init__(
        self,
        message: str,
        rail: str = "unknown",
        decision: str = "BLOCKED",
        details: Optional[dict] = None,
    ):
        super().__init__(message, decision=decision, details=details)
        self.rail = rail


class CrossXQuarantinedError(CrossXSecurityError):
    """Raised when an agent is quarantined due to a high-severity cyber threat."""
    pass


class CrossXAuthError(CrossXSecurityError):
    """Raised when agent credentials fail authentication or are revoked."""
    pass
