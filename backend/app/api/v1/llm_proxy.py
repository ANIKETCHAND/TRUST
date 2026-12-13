import json
import time
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user_optional
from app.core.config import settings
from app.core.database import get_db
from app.models.agent import Agent, AgentStatus
from app.models.user import User
from app.schemas.llm_proxy import (
    ChatCompletionRequest,
    GuardrailsCheckRequest,
    GuardrailsCheckResponse,
    RetrievalCheckRequest,
    RetrievalCheckResponse,
)
from app.services.agent_service import agent_service
from app.services.llm_proxy_service import llm_proxy_service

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
        # Buffered post-rail SSE stream in OpenAI chunk format
        msg = (payload.get("choices") or [{}])[0].get("message") or {}
        content = str(msg.get("content") or "")
        comp_id = payload.get("id", "chatcmpl-crossx")
        model = payload.get("model", req.model)
        created = payload.get("created", int(time.time()))

        async def _sse_gen():
            chunk_size = 80
            for i in range(0, max(len(content), 1), chunk_size):
                piece = content[i:i + chunk_size]
                delta = {"role": "assistant", "content": piece} if i == 0 else {"content": piece}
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
    return llm_proxy_service.update_guardrails_config(payload)
