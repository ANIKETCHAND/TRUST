from typing import Optional
from fastapi import APIRouter, Depends, Header, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_agent
from app.core.config import settings
from app.core.database import get_db
from app.models.agent import Agent
from app.schemas.gateway import (
    DynamicToolRegisterRequest,
    GatewayExecuteRequest,
    GatewayExecuteResponse,
)
from app.services.gateway_service import gateway_service
from app.services.session_taint_service import session_taint_service
from app.services.tool_registry import tool_registry

router = APIRouter()


def _extract_client_ip(request: Request) -> str:
    direct_ip = request.client.host if request.client else "127.0.0.1"
    if direct_ip in settings.TRUSTED_PROXY_IPS:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.headers.get("x-real-ip") or direct_ip
    return direct_ip


def _inject_session_header(req: GatewayExecuteRequest, request: Request) -> None:
    hdr_session = request.headers.get("x-session-id") or request.headers.get("x-crossx-session-id")
    if hdr_session and not req.session_id and "session_id" not in req.context:
        req.session_id = hdr_session


@router.post(
    "/execute",
    response_model=GatewayExecuteResponse,
    responses={
        403: {"model": GatewayExecuteResponse, "description": "Operation blocked by security policy"},
        401: {"description": "Missing, invalid, expired, or revoked credentials"},
    },
    tags=["Security Gateway"],
)
async def execute_tool(
    req: GatewayExecuteRequest,
    request: Request,
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Central Security Gateway Execution Endpoint.
    Intercepts built-in and dynamic/external tool requests, enforces persistent
    session taint, input/execution/dialog/output rails, and deterministic RBAC.
    """
    _inject_session_header(req, request)
    client_ip = _extract_client_ip(request)
    response = await gateway_service.execute_tool_request(
        db=db,
        agent=agent,
        req=req,
        client_ip=client_ip,
    )

    if response.decision != "ALLOWED":
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=response.model_dump(),
        )

    return response


@router.post(
    "/inspect",
    response_model=GatewayExecuteResponse,
    responses={
        403: {"model": GatewayExecuteResponse, "description": "Preflight inspection blocked by security policy"},
        401: {"description": "Missing, invalid, expired, or revoked credentials"},
    },
    tags=["Security Gateway"],
)
async def inspect_tool(
    req: GatewayExecuteRequest,
    request: Request,
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Pre-flight Security Inspection Endpoint (Section 18).
    Evaluates zero-trust policies, persistent taint, DLP, input/execution rails,
    and threat rules WITHOUT executing the tool (supports dynamic external tools).
    """
    _inject_session_header(req, request)
    client_ip = _extract_client_ip(request)
    response = await gateway_service.inspect_tool_request(
        db=db,
        agent=agent,
        req=req,
        client_ip=client_ip,
    )

    if response.decision != "ALLOWED":
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=response.model_dump(),
        )

    return response


@router.post(
    "/tools/register",
    status_code=status.HTTP_201_CREATED,
    tags=["Security Gateway"],
)
async def register_dynamic_gateway_tool(
    req: DynamicToolRegisterRequest,
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Dynamically registers a custom or external agent tool (MCP, LangChain, CrewAI,
    OpenAI function) with its JSON Schema and egress/taint metadata so the Gateway
    can enforce schema + RBAC policies on it.
    """
    db_tool = await tool_registry.register_dynamic_tool_in_db(
        db=db,
        name=req.name,
        display_name=req.display_name,
        description=req.description,
        category=req.category,
        supported_operations=req.supported_operations,
        parameters_schema=req.parameters_schema,
        risk_level=req.risk_level,
        source=req.source,
        is_egress=req.is_egress,
        produces_untrusted_data=req.produces_untrusted_data,
        is_protected=req.is_protected,
        tenant_id=agent.tenant_id,
    )
    return {
        "status": "REGISTERED",
        "tool": {
            "id": db_tool.id,
            "name": db_tool.name,
            "display_name": db_tool.display_name,
            "category": db_tool.category.value if hasattr(db_tool.category, "value") else str(db_tool.category),
            "supported_operations": db_tool.supported_operations,
            "configuration": db_tool.configuration,
            "is_protected": db_tool.is_protected,
        },
        "registered_by_agent": agent.id,
    }


@router.get("/session-state", tags=["Security Gateway"])
async def get_gateway_session_state(
    session_id: Optional[str] = Query(None),
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
):
    """Returns persistent server-side taint and tool history for an agent session."""
    sid = session_id or x_session_id or f"agent_session_{agent.id}"
    state = await session_taint_service.get_state(
        db=db, agent_id=agent.id, session_id=sid, tenant_id=agent.tenant_id
    )
    return {"agent_id": agent.id, "session_id": sid, **state}


@router.post("/session-state/reset", tags=["Security Gateway"])
async def reset_gateway_session_state(
    session_id: Optional[str] = Query(None),
    x_session_id: Optional[str] = Header(None, alias="X-Session-Id"),
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
):
    """Clears persistent taint and history for an agent session."""
    sid = session_id or x_session_id or f"agent_session_{agent.id}"
    await session_taint_service.clear_session(
        db=db, agent_id=agent.id, session_id=sid, tenant_id=agent.tenant_id
    )
    return {"status": "RESET", "agent_id": agent.id, "session_id": sid}
