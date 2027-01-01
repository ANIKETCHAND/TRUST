from pathlib import Path
import pytest
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport

from app.main import app


@pytest.mark.asyncio
async def test_security_headers_present_on_api_responses():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "camera=()" in (resp.headers.get("permissions-policy") or "")


@pytest.mark.asyncio
async def test_spa_static_serving_blocks_path_traversal():
    """Verify serve_spa cannot escape frontend/dist even with traversal segments."""
    frontend_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    if not frontend_dist.exists():
        pytest.skip("frontend/dist not built in this environment")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Attempt to traverse to backend/.env or backend/app/main.py
        resp = await client.get("/../../backend/app/main.py")
        # Either blocked at ASGI normalization (404/403) or served index.html, NEVER Python source
        assert "from fastapi import" not in resp.text
        assert resp.status_code in (200, 403, 404)

        resp_encoded = await client.get("/%2e%2e/%2e%2e/backend/.env")
        assert "SECRET_KEY=" not in resp_encoded.text
        assert "GEMINI_API_KEY=" not in resp_encoded.text
        assert resp_encoded.status_code in (200, 403, 404)

        resp_null = await client.get("/index.html%00.png")
        assert resp_null.status_code in (400, 403, 404)


def test_cors_never_pairs_wildcard_with_credentials():
    """Ensure CORSMiddleware never combines allow_origins=['*'] with allow_credentials=True."""
    for middleware in app.user_middleware:
        if middleware.cls.__name__ == "CORSMiddleware":
            origins = middleware.kwargs.get("allow_origins", [])
            allow_credentials = middleware.kwargs.get("allow_credentials", False)
            if "*" in origins:
                assert allow_credentials is False, (
                    "CORS wildcard origin must not be combined with allow_credentials=True"
                )


def test_unhandled_exception_handler_registered():
    """Ensure a generic Exception handler exists to avoid leaking stack traces."""
    assert Exception in app.exception_handlers


def test_frontend_has_no_duplicate_assets_or_backend_python_files():
    repo_root = Path(__file__).resolve().parent.parent.parent
    frontend_dir = repo_root / "frontend"
    assert not (frontend_dir / "illos").exists(), "Duplicate frontend/illos should be removed"
    assert not (frontend_dir / "src" / "api").exists(), "Duplicate frontend/src/api shim should be removed"
    assert (frontend_dir / "public" / "illos").exists(), "Canonical frontend/public/illos must exist"
    assert (repo_root / "api" / "index.py").exists(), "Vercel serverless entrypoint api/index.py must remain"

    py_files_in_frontend = [
        p for p in frontend_dir.rglob("*.py")
        if "node_modules" not in p.parts and "dist" not in p.parts
    ]
    assert py_files_in_frontend == [], f"Unexpected Python files in frontend/: {py_files_in_frontend}"
