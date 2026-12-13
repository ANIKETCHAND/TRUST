from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class GatewayExecuteRequest(BaseModel):
    tool: str = Field(..., description="Target tool identifier (e.g. 'filesystem_tool' or custom/external tool)")
    operation: str = Field(..., description="Action to perform (e.g. 'read_file' or 'call')")
    resource: str = Field(..., description="Target resource path or identifier (e.g. 'reports/summary.txt')")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Parameters to pass to the tool")
    context: Dict[str, Any] = Field(default_factory=dict, description="Execution context, delegation token, session_id, etc.")
    session_id: Optional[str] = Field(None, description="Explicit session identifier for persistent taint & dialog tracking")
    execution_mode: Optional[str] = Field(None, description="'builtin' | 'external_validated'")
    tool_schema: Optional[Dict[str, Any]] = Field(None, description="Optional JSON Schema for external/dynamic tool parameter validation")


class GatewayExecuteResponse(BaseModel):
    request_id: str
    event_id: str
    decision: str  # ALLOWED, BLOCKED, APPROVAL_REQUIRED
    execution_status: str  # SUCCESS, FAILED, BLOCKED, INSPECTED, APPROVED_EXTERNAL
    result: Optional[Any] = None
    error: Optional[str] = None
    reason: str
    execution_duration_ms: Optional[float] = None
    session_tainted: bool = False
    tool_source: str = "builtin"
    rail_verdicts: Optional[List[Dict[str, Any]]] = None


class DynamicToolRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    display_name: Optional[str] = Field(None, max_length=128)
    description: Optional[str] = None
    category: str = Field("system", description="filesystem | database | http_api | mcp | system")
    supported_operations: List[str] = Field(default_factory=lambda: ["execute", "call"])
    parameters_schema: Optional[Dict[str, Any]] = None
    risk_level: str = Field("MEDIUM", description="LOW | MEDIUM | HIGH | CRITICAL")
    source: str = Field("external", description="sdk | mcp | langchain | crewai | openai | external")
    is_egress: bool = False
    produces_untrusted_data: bool = False
    is_protected: bool = True
