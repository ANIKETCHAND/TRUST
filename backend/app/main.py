from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from app.api.v1.router import api_router
from app.core.config import settings
from app.core.database import async_session_maker, init_db, ensure_db_bootstrapped
from app.core.exceptions import AgentTrustException
from app.services.tool_registry import tool_registry
from app.services.test_agent_service import test_agent_service

logger = logging.getLogger("agenttrust")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize DB tables, register tools, test agent, and baseline telemetry
    await ensure_db_bootstrapped()
    yield
    # Shutdown logic (if any)


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="CrossX: Production-Oriented AI Agent Security Platform",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS Middleware (never combine wildcard origin with credentials)
_allow_wildcard_origin = "*" in settings.ALLOWED_ORIGINS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=not _allow_wildcard_origin,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Agent-Key", "X-Request-ID", "X-Session-Id", "X-CrossX-Session-Id"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


@app.exception_handler(AgentTrustException)
async def agenttrust_exception_handler(request: Request, exc: AgentTrustException):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "details": exc.details,
                "path": request.url.path
            }
        }
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected internal error occurred.",
                "details": {},
                "path": request.url.path
            }
        }
    )


app.include_router(api_router, prefix=settings.API_V1_STR)
if settings.API_V1_STR != "/v1":
    app.include_router(api_router, prefix="/v1")


@app.get("/api", tags=["System"])
@app.get("/api/health", tags=["System"])
@app.get("/api/index.py", include_in_schema=False)
@app.get("/api/index", include_in_schema=False)
async def api_health_root():
    return {
        "status": "healthy",
        "platform": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "docs": "/docs",
        "health": f"{settings.API_V1_STR}/health"
    }

# Serve compiled frontend if present
frontend_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if frontend_dist.exists():
    frontend_dist_resolved = frontend_dist.resolve()
    assets_dir = frontend_dist_resolved / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend_assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        # Prevent catching unmatched API or documentation endpoints
        if full_path == "api" or full_path.startswith("api/") or full_path == "v1" or full_path.startswith("v1/") or full_path in ("docs", "redoc", "openapi.json"):
            return JSONResponse(status_code=404, content={"detail": f"Path /{full_path} not found"})
        # Reject null bytes before filesystem resolution
        if "\x00" in full_path:
            return JSONResponse(status_code=400, content={"detail": "Invalid path"})
        # Resolve and confine file path strictly within frontend_dist to prevent path traversal
        file_path = (frontend_dist_resolved / full_path).resolve()
        if not file_path.is_relative_to(frontend_dist_resolved):
            return JSONResponse(status_code=403, content={"detail": "Access denied"})
        if file_path.is_file():
            return FileResponse(str(file_path))
        index_file = frontend_dist_resolved / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        return JSONResponse(status_code=404, content={"detail": "Not found"})
else:
    @app.get("/", tags=["System"])
    async def root():
        return {
            "platform": settings.PROJECT_NAME,
            "version": settings.VERSION,
            "docs": "/docs",
            "health": f"{settings.API_V1_STR}/health"
        }
