from datetime import datetime
from typing import Optional
from sqlalchemy import Boolean, DateTime, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.models.base import TimeStampedModel


class SessionSecurityState(TimeStampedModel):
    """
    Persistent server-side session security state for tracking cross-request
    untrusted data taint, provenance linkage, and tool execution history.
    """

    __tablename__ = "session_security_states"
    __table_args__ = (
        UniqueConstraint("tenant_id", "agent_id", "session_id", name="uq_session_security_tenant_agent_session"),
    )

    agent_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    tainted: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    taint_level: Mapped[str] = mapped_column(String(32), default="CLEAN", nullable=False)
    taint_sources: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    tool_history: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    turn_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_provenance_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
