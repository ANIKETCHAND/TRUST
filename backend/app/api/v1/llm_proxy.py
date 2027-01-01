import json
import time
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user_optional
from app.core.config import settings
from app.core.database import get_db
from app.guardrails.config_loader import get_active_config
from app.guardrails.dialog_rails import dialog_rails
from app.guardrails.output_rails import output_rails
from app.models.agent import Agent, AgentStatus
from app.models.user import User
from app.schemas.llm_proxy import (
    ChatCompletionRequest,
    GuardrailsCheckRequest,
    GuardrailsCheckResponse,
    NeMoCheckRequest,
    NeMoCheckResponse,
    RetrievalCheckRequest,
    RetrievalCheckResponse,
)
from app.services.agent_service import agent_service
from app.services.llm_proxy_service import PROXY_SYSTEM_AGENT_ID, llm_proxy_service
from app.services.session_taint_service import session_taint_service

router = APIRouter()


async def _resolve_optional_agent_and_key(
    db: AsyncSession,
    authorization: Optional[str],
    x_agent_key: Optional[str],
    current_user: Optional[User],
) -> tuple[Optional[Agent], Optional[str]]:
    """
    Supports:
    - Agent key via X-Agent-Key or Authorization: Bearer agk_live_...
    - Operator JWT via Authorization: Bearer <jwt>
    - OpenAI client passing upstream LLM key in Authorization: Bearer sk-...
    """
    upstream_key: Optional[str] = None
    agent_token: Optional[str] = None

    if x_agent_key:
        agent_token = x_agent_key
    if authorization:
        raw = authorization[7:].strip() if authorization.lower().startswith("bearer ") else authorization.strip()
        if raw.startswith("agk_live_") or raw.startswith("agk_"):
            agent_token = agent_token or raw
        elif current_user is None:
            # Treat non-JWT, non-agk bearer token as upstream LLM API key
            upstream_key = raw

    if agent_token:
        agent = await agent_service.authenticate_agent(db, agent_token)
        if not agent:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid, expired, or revoked agent credentials.",
            )
        if agent.status in [AgentStatus.QUARANTINED, AgentStatus.SUSPENDED, AgentStatus.REVOKED, AgentStatus.OFFLINE, AgentStatus.INACTIVE]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Agent '{agent.name}' is currently {agent.status.value.upper()}. Access denied.",
            )
        return agent, upstream_key

    if settings.ENVIRONMENT == "production" and current_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required in production: provide X-Agent-Key, agk_live_ token, or user Bearer token.",
        )

    return None, upstream_key


@router.post("/chat/completions", tags=["Inline Guardian Proxy"])
async def openai_chat_completions_proxy(
    req: ChatCompletionRequest,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_agent_key: Optional[str] = Header(None, alias="X-Agent-Key"),
    x_upstream_api_key: Optional[str] = Header(None, alias="X-Upstream-Api-Key"),
    x_upstream_provider: Optional[str] = Header(None, alias="X-Upstream-Provider"),
    x_upstream_base_url: Optional[str] = Header(None, alias="X-Upstream-Base-Url"),
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """
    NeMo-Server-style OpenAI-compatible inline guardian proxy (/v1/chat/completions).
    Enforces Input -> Dialog -> Retrieval -> Upstream LLM / Tool Execution -> Output Rails.
    """
    agent, bearer_upstream = await _resolve_optional_agent_and_key(db, authorization, x_agent_key, current_user)
    client_ip = request.client.host if request.client else "127.0.0.1"

    status_code, payload = await llm_proxy_service.proxy_chat_completion(
        db=db,
        req=req,
        agent=agent,
        client_ip=client_ip,
        header_upstream_key=x_upstream_api_key or bearer_upstream,
        header_provider=x_upstream_provider,
        header_base_url=x_upstream_base_url,
        header_session_id=x_session_id,
    )

    if status_code != 200:
        return JSONResponse(status_code=status_code, content=payload)

    if req.stream:
        if isinstance(payload.get("error"), dict) and not payload.get("choices"):
            err_obj = payload["error"]

            async def _err_sse():
                frame = {
                    "error": {
                        "message": err_obj.get("message") or "Blocked by CrossX guardrails.",
                        "type": "guardrails_violation",
                        "code": err_obj.get("code") or "CROSSX_GUARDRAIL_BLOCKED",
                    },
                    "crossx_guardrails": payload.get("crossx_guardrails"),
                }
                yield f"data: {json.dumps(frame)}\n\n"
                yield "data: [DONE]\n\n"

            return StreamingResponse(_err_sse(), media_type="text/event-stream")

        # NeMo RollingBuffer SSE stream: evaluates rolling output windows with context overlap
        msg = (payload.get("choices") or [{}])[0].get("message") or {}
        content = llm_proxy_service._extract_message_text(msg.get("content"))
        comp_id = payload.get("id", "chatcmpl-crossx")
        model = payload.get("model", req.model)
        created = payload.get("created", int(time.time()))
        stream_cfg = get_active_config().rails.output.streaming
        chunk_size = max(20, int(stream_cfg.chunk_size or 200))
        context_size = max(128, int(stream_cfg.context_size or 50))
        output_mode = (req.guardrails.mode if req.guardrails else None) or "block"

        async def _sse_gen():
            rolling_ctx = ""
            first = True
            if not content:
                content_slices = [""]
            else:
                content_slices = [content[i : i + chunk_size] for i in range(0, len(content), chunk_size)]

            for piece in content_slices:
                window = rolling_ctx + piece
                if window and ("output" in (req.guardrails.rail_types if req.guardrails else ["output"])):
                    scan = output_rails.inspect_and_sanitize(window, mode=output_mode)
                    if not scan.allowed:
                        err_frame = {
                            "error": {
                                "message": scan.reason or "Output Rail Blocked stream window.",
                                "type": "guardrails_violation",
                                "code": "CROSSX_STREAM_OUTPUT_BLOCKED",
                            }
                        }
                        yield f"data: {json.dumps(err_frame)}\n\n"
                        yield "data: [DONE]\n\n"
                        return
                rolling_ctx = window[-context_size:] if context_size > 0 else ""
                delta = {"role": "assistant", "content": piece} if first else {"content": piece}
                first = False
                frame = {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": None}],
                }
                yield f"data: {json.dumps(frame)}\n\n"
            end_frame = {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                "crossx_guardrails": payload.get("crossx_guardrails"),
            }
            yield f"data: {json.dumps(end_frame)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(_sse_gen(), media_type="text/event-stream")

    return payload


@router.get("/models", tags=["Inline Guardian Proxy"])
async def list_proxy_models():
    """OpenAI-compatible /v1/models discovery endpoint for CrossX Guardian Proxy."""
    models = [
        {"id": "crossx-guardian-proxy", "object": "model", "owned_by": "crossx"},
        {"id": settings.UPSTREAM_LLM_MODEL or "gpt-4o-mini", "object": "model", "owned_by": "crossx-proxy"},
    ]
    return {"object": "list", "data": models}


@router.post(
    "/guardrails/check",
    response_model=GuardrailsCheckResponse,
    tags=["Inline Guardian Proxy"],
)
async def guardrails_check(
    req: GuardrailsCheckRequest,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_agent_key: Optional[str] = Header(None, alias="X-Agent-Key"),
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """
    Standalone 5-stage NeMo-style guardrails evaluation endpoint (/api/v1/guardrails/check).
    Evaluates input, dialog, retrieval, execution, and output rails and persists session taint.
    """
    if x_session_id and not req.session_id:
        req.session_id = x_session_id
    agent, _ = await _resolve_optional_agent_and_key(db, authorization, x_agent_key, current_user)
    client_ip = request.client.host if request.client else "127.0.0.1"
    result = await llm_proxy_service.run_guardrails_check(
        db=db, req=req, agent=agent, client_ip=client_ip
    )
    if not result.allowed and req.enforce:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content=result.model_dump())
    return result


@router.post(
    "/guardrails/retrieval",
    response_model=RetrievalCheckResponse,
    tags=["Inline Guardian Proxy"],
)
async def guardrails_retrieval_check(
    req: RetrievalCheckRequest,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_agent_key: Optional[str] = Header(None, alias="X-Agent-Key"),
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """
    Dedicated RAG / Retrieval chunk inspection & sanitization endpoint.
    Filters indirect prompt injections and marks server-side session taint.
    """
    agent, _ = await _resolve_optional_agent_and_key(db, authorization, x_agent_key, current_user)
    sid = req.session_id or x_session_id or (f"agent_session_{agent.id}" if agent else "default_retrieval_session")
    client_ip = request.client.host if request.client else "127.0.0.1"
    result = await llm_proxy_service.evaluate_retrieval_chunks(
        db=db,
        chunks=req.chunks,
        session_id=sid,
        agent=agent,
        query=req.query,
        source_trust=req.source_trust,
        mode=req.mode,
        enforce=req.enforce,
        client_ip=client_ip,
    )
    if not result.allowed and req.enforce:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content=result.model_dump())
    return result


@router.get("/guardrails/config", tags=["Inline Guardian Proxy"])
async def get_guardrails_config():
    """Returns active declarative guardrails configuration."""
    return llm_proxy_service.get_guardrails_config()


@router.put("/guardrails/config", tags=["Inline Guardian Proxy"])
async def update_guardrails_config(
    payload: Dict[str, Any],
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    """Updates declarative guardrails configuration at runtime."""
    if settings.ENVIRONMENT == "production" and current_user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        return llm_proxy_service.update_guardrails_config(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))


@router.get("/rails/configs", tags=["Inline Guardian Proxy"])
async def list_rails_configs():
    """NeMo Server Parity: Lists available declarative guardrails configurations."""
    cfg = get_active_config()
    return [
        {
            "id": cfg.profile or "enterprise-guardian",
            "version": cfg.version,
            "stages": ["input", "dialog", "retrieval", "execution", "output"],
        }
    ]


@router.post("/checks", response_model=NeMoCheckResponse, response_model_exclude_none=True, tags=["Inline Guardian Proxy"])
async def nemo_checks_endpoint(
    req: NeMoCheckRequest,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_agent_key: Optional[str] = Header(None, alias="X-Agent-Key"),
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """
    NeMo Server Parity: Standalone rail evaluation endpoint (/v1/checks).
    Determines rails from message roles when rail_types is omitted and returns
    NeMo-compatible {status, content, rail, reason, tool_violations}.
    """
    agent, _ = await _resolve_optional_agent_and_key(db, authorization, x_agent_key, current_user)
    client_ip = request.client.host if request.client else "127.0.0.1"
    gr_opts = req.guardrails
    rail_types = list(gr_opts.rail_types) if (gr_opts and gr_opts.rail_types) else None

    if not rail_types:
        roles = {m.get("role") for m in req.messages if isinstance(m, dict)}
        inferred = []
        if "user" in roles or "system" in roles:
            inferred.extend(["input", "dialog"])
        if "tool" in roles or any(isinstance(m, dict) and m.get("tool_calls") for m in req.messages):
            inferred.append("execution")
        if "assistant" in roles:
            inferred.append("output")
        rail_types = inferred or ["input"]

    # Extract last assistant message for output checking and all assistant tool_calls for execution checking
    last_assistant_text = None
    all_tool_calls = []
    for m in req.messages:
        if isinstance(m, dict) and m.get("role") == "assistant":
            extracted = llm_proxy_service._extract_message_text(m.get("content"))
            if extracted:
                last_assistant_text = extracted
            if m.get("tool_calls"):
                all_tool_calls.extend(m.get("tool_calls"))
    last_tool_calls = all_tool_calls if all_tool_calls else None

    sid = req.session_id or (gr_opts.thread_id if gr_opts else None) or x_session_id
    chk_req = GuardrailsCheckRequest(
        session_id=sid,
        rail_types=rail_types,
        messages=req.messages,
        tools=req.tools,
        tool_calls=last_tool_calls if "execution" in rail_types else None,
        output_text=last_assistant_text if "output" in rail_types else None,
        enforce=req.enforce,
        context=dict(gr_opts.context or {}) if gr_opts else {},
    )
    res = await llm_proxy_service.run_guardrails_check(db=db, req=chk_req, agent=agent, client_ip=client_ip)

    if res.allowed:
        if "output" in rail_types and res.sanitized_output is not None:
            content_out = res.sanitized_output
        elif res.sanitized_prompt is not None:
            content_out = res.sanitized_prompt
        else:
            content_out = ""
    else:
        content_out = "I'm sorry, I can't respond to that."

    out_payload = NeMoCheckResponse(
        status=res.status,
        content=content_out,
        rail=res.blocked_by_rail,
        reason=res.reason,
        tool_violations=res.tool_violations or None,
        session_id=res.session_id,
        session_tainted=res.session_tainted,
        rail_verdicts=res.rail_verdicts,
        stats=res.stats,
    )
    if not res.allowed and req.enforce:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content=out_payload.model_dump(exclude_none=True))
    return out_payload


@router.post("/guardrails/session/reset", tags=["Inline Guardian Proxy"])
async def reset_guardian_session(
    payload: Optional[Dict[str, Any]] = None,
    session_id: Optional[str] = None,
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_agent_key: Optional[str] = Header(None, alias="X-Agent-Key"),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """Clears persistent taint, turn count, and dialog state for a Guardian session."""
    agent, _ = await _resolve_optional_agent_and_key(db, authorization, x_agent_key, current_user)
    sid = (payload or {}).get("session_id") or session_id or x_session_id or "guardian-ui-sess-01"
    agent_id = agent.id if agent else PROXY_SYSTEM_AGENT_ID
    tenant_id = agent.tenant_id if agent else "default_tenant"
    await session_taint_service.clear_session(db=db, agent_id=agent_id, session_id=sid, tenant_id=tenant_id)
    dialog_rails.reset_session(sid)
    return {"status": "RESET", "session_id": sid, "agent_id": agent_id}
