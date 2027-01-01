from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, Field


class RetrievedChunkInput(BaseModel):
    content: str
    source: str = "unknown"
    trust_level: str = "UNTRUSTED"
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GuardrailsProxyOptions(BaseModel):
    session_id: Optional[str] = None
    thread_id: Optional[str] = None
    config_id: Optional[str] = None
    config_ids: Optional[List[str]] = None
    rail_types: List[str] = Field(default_factory=lambda: ["input", "dialog", "retrieval", "execution", "output"])
    retrieved_chunks: Optional[List[Union[str, RetrievedChunkInput, Dict[str, Any]]]] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    enforce: bool = True
    mode: Literal["block", "redact"] = "block"
    retrieval_mode: Literal["omit", "block", "redact"] = "omit"
    check_facts: bool = False
    parallel: bool = False
    upstream_provider: Optional[str] = None
    upstream_base_url: Optional[str] = None
    upstream_model: Optional[str] = None
    upstream_api_key: Optional[str] = None
    allow_local_test_backend: bool = True
    tool_schemas: Optional[Dict[str, Any]] = None


class ChatCompletionRequest(BaseModel):
    model: str = "gpt-4o-mini"
    messages: List[Dict[str, Any]] = Field(..., min_length=1)
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Any] = None
    parallel_tool_calls: Optional[bool] = None
    temperature: Optional[float] = 0.2
    max_tokens: Optional[int] = None
    max_completion_tokens: Optional[int] = None
    stream: bool = False
    user: Optional[str] = None
    guardrails: Optional[GuardrailsProxyOptions] = None


class GuardrailsCheckRequest(BaseModel):
    session_id: Optional[str] = None
    rail_types: List[str] = Field(default_factory=lambda: ["input", "dialog", "retrieval", "execution", "output"])
    prompt: Optional[str] = None
    messages: Optional[List[Dict[str, Any]]] = None
    retrieved_chunks: Optional[List[Union[str, RetrievedChunkInput, Dict[str, Any]]]] = None
    tools: Optional[List[Dict[str, Any]]] = None
    tool_calls: Optional[List[Dict[str, Any]]] = None
    tool_results: Optional[List[Dict[str, Any]]] = None
    output_text: Optional[str] = None
    enforce: bool = True
    mode: Literal["block", "redact"] = "block"
    retrieval_mode: Literal["omit", "block", "redact"] = "omit"
    check_facts: bool = False
    context: Dict[str, Any] = Field(default_factory=dict)


class GuardrailsCheckResponse(BaseModel):
    status: Literal["passed", "modified", "blocked"]
    allowed: bool
    blocked_by_rail: Optional[str] = None
    reason: Optional[str] = None
    session_id: str
    session_tainted: bool = False
    detection_mode: str = "deterministic_ml"
    rail_verdicts: List[Dict[str, Any]] = Field(default_factory=list)
    sanitized_prompt: Optional[str] = None
    sanitized_chunks: Optional[List[Dict[str, Any]]] = None
    sanitized_output: Optional[str] = None
    tool_violations: List[Dict[str, Any]] = Field(default_factory=list)
    stats: Dict[str, Any] = Field(default_factory=dict)
    event_id: Optional[str] = None


class NeMoChecksOptions(BaseModel):
    config_ids: Optional[List[str]] = None
    rail_types: Optional[List[str]] = None
    thread_id: Optional[str] = None
    context: Optional[Dict[str, Any]] = None


class NeMoCheckRequest(BaseModel):
    model: Optional[str] = "gpt-4o-mini"
    messages: List[Dict[str, Any]] = Field(..., min_length=1)
    tools: Optional[List[Dict[str, Any]]] = None
    guardrails: Optional[NeMoChecksOptions] = None
    session_id: Optional[str] = None
    enforce: bool = False


class NeMoCheckResponse(BaseModel):
    status: Literal["passed", "modified", "blocked"]
    content: str = ""
    rail: Optional[str] = None
    reason: Optional[str] = None
    tool_violations: Optional[List[Dict[str, Any]]] = None
    session_id: Optional[str] = None
    session_tainted: bool = False
    rail_verdicts: List[Dict[str, Any]] = Field(default_factory=list)
    stats: Dict[str, Any] = Field(default_factory=dict)


class RetrievalCheckRequest(BaseModel):
    session_id: Optional[str] = None
    query: Optional[str] = None
    chunks: List[Union[str, RetrievedChunkInput, Dict[str, Any]]] = Field(..., min_length=1)
    source_trust: str = "UNTRUSTED"
    mode: Literal["omit", "block", "redact"] = "omit"
    enforce: bool = True


class RetrievalCheckResponse(BaseModel):
    allowed: bool
    tainted: bool
    session_id: str
    safe_chunks: List[Dict[str, Any]] = Field(default_factory=list)
    blocked_chunks: List[Dict[str, Any]] = Field(default_factory=list)
    sanitized_context: str = ""
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    reason: Optional[str] = None
    event_id: Optional[str] = None
