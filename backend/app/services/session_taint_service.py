import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.session_security import SessionSecurityState

logger = logging.getLogger("crossx.session_taint")


class SessionTaintService:
    """
    Persists server-side session security state (untrusted data taint, provenance
    chain, and cross-request tool call history) in SQLAlchemy DB with optional
    Redis read-through caching when REDIS_URL is configured.
    """

    def __init__(self) -> None:
        self._redis_client = None
        self._redis_init_attempted = False

    def _get_redis(self):
        if not settings.REDIS_URL:
            return None
        if self._redis_client is not None:
            return self._redis_client
        if self._redis_init_attempted:
            return None
        self._redis_init_attempted = True
        try:
            import redis.asyncio as aioredis  # type: ignore

            self._redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        except Exception as exc:
            logger.debug(f"Redis cache unavailable, using DB persistence only: {exc}")
            self._redis_client = None
        return self._redis_client

    @staticmethod
    def _redis_key(tenant_id: str, agent_id: str, session_id: str) -> str:
        return f"crossx:session_taint:{tenant_id}:{agent_id}:{session_id}"

    @staticmethod
    def _default_state() -> Dict[str, Any]:
        return {
            "tainted": False,
            "taint_level": "CLEAN",
            "taint_sources": [],
            "tool_history": [],
            "turn_count": 0,
            "last_provenance_id": None,
            "expires_at": None,
        }

    @staticmethod
    def _serialize_record(record: SessionSecurityState) -> Dict[str, Any]:
        return {
            "tainted": bool(record.tainted),
            "taint_level": record.taint_level or ("UNTRUSTED" if record.tainted else "CLEAN"),
            "taint_sources": list(record.taint_sources or []),
            "tool_history": list(record.tool_history or []),
            "turn_count": int(record.turn_count or 0),
            "last_provenance_id": record.last_provenance_id,
            "expires_at": record.expires_at.isoformat() if record.expires_at else None,
        }

    async def _cache_state(self, tenant_id: str, agent_id: str, session_id: str, state: Dict[str, Any]) -> None:
        client = self._get_redis()
        if not client:
            return
        try:
            ttl = max(int(settings.SESSION_TAINT_TTL_SECONDS or 1800), 60)
            await client.setex(self._redis_key(tenant_id, agent_id, session_id), ttl, json.dumps(state))
        except Exception as exc:
            logger.debug(f"Redis cache write skipped: {exc}")

    async def _get_or_create_record(
        self,
        db: AsyncSession,
        agent_id: str,
        session_id: str,
        tenant_id: str = "default_tenant",
    ) -> SessionSecurityState:
        stmt = select(SessionSecurityState).where(
            SessionSecurityState.tenant_id == tenant_id,
            SessionSecurityState.agent_id == agent_id,
            SessionSecurityState.session_id == session_id,
        )
        res = await db.execute(stmt)
        record = res.scalars().first()
        now = datetime.now(timezone.utc)
        ttl_delta = timedelta(seconds=max(int(settings.SESSION_TAINT_TTL_SECONDS or 1800), 60))

        if record:
            if record.expires_at is not None:
                exp = record.expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp <= now:
                    record.tainted = False
                    record.taint_level = "CLEAN"
                    record.taint_sources = []
                    record.tool_history = []
                    record.turn_count = 0
                    record.last_provenance_id = None
            record.expires_at = now + ttl_delta
            return record

        record = SessionSecurityState(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            agent_id=agent_id,
            session_id=session_id,
            tainted=False,
            taint_level="CLEAN",
            taint_sources=[],
            tool_history=[],
            turn_count=0,
            last_provenance_id=None,
            expires_at=now + ttl_delta,
        )
        db.add(record)
        await db.flush()
        return record

    async def get_state(
        self,
        db: AsyncSession,
        agent_id: str,
        session_id: str,
        tenant_id: str = "default_tenant",
    ) -> Dict[str, Any]:
        if not session_id:
            return self._default_state()

        client = self._get_redis()
        if client:
            try:
                cached = await client.get(self._redis_key(tenant_id, agent_id, session_id))
                if cached:
                    return json.loads(cached)
            except Exception as exc:
                logger.debug(f"Redis cache read skipped: {exc}")

        stmt = select(SessionSecurityState).where(
            SessionSecurityState.tenant_id == tenant_id,
            SessionSecurityState.agent_id == agent_id,
            SessionSecurityState.session_id == session_id,
        )
        res = await db.execute(stmt)
        record = res.scalars().first()
        if not record:
            return self._default_state()

        now = datetime.now(timezone.utc)
        if record.expires_at is not None:
            exp = record.expires_at if record.expires_at.tzinfo else record.expires_at.replace(tzinfo=timezone.utc)
            if exp <= now:
                return self._default_state()

        state = self._serialize_record(record)
        await self._cache_state(tenant_id, agent_id, session_id, state)
        return state

    async def mark_tainted(
        self,
        db: AsyncSession,
        agent_id: str,
        session_id: str,
        source: str,
        tool_name: str = "retrieval",
        reason: str = "Untrusted external or retrieved content ingested",
        provenance_id: Optional[str] = None,
        tenant_id: str = "default_tenant",
    ) -> Dict[str, Any]:
        record = await self._get_or_create_record(db, agent_id, session_id, tenant_id=tenant_id)
        record.tainted = True
        record.taint_level = "UNTRUSTED"
        sources = list(record.taint_sources or [])
        sources.append({
            "source": source[:256],
            "tool": tool_name,
            "reason": reason[:512],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        record.taint_sources = sources[-25:]
        if provenance_id:
            record.last_provenance_id = provenance_id
        await db.flush()
        state = self._serialize_record(record)
        await self._cache_state(tenant_id, agent_id, session_id, state)
        return state

    async def record_tool_turn(
        self,
        db: AsyncSession,
        agent_id: str,
        session_id: str,
        tool_name: str,
        operation: str,
        resource: str,
        provenance_id: Optional[str] = None,
        tainted: Optional[bool] = None,
        taint_source: Optional[str] = None,
        taint_reason: Optional[str] = None,
        tenant_id: str = "default_tenant",
    ) -> Dict[str, Any]:
        record = await self._get_or_create_record(db, agent_id, session_id, tenant_id=tenant_id)
        history = list(record.tool_history or [])
        history.append({
            "tool": tool_name,
            "operation": operation,
            "resource": resource[:256],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        record.tool_history = history[-50:]
        record.turn_count = int(record.turn_count or 0) + 1
        if provenance_id:
            record.last_provenance_id = provenance_id
        if tainted is True:
            record.tainted = True
            record.taint_level = "UNTRUSTED"
            sources = list(record.taint_sources or [])
            sources.append({
                "source": (taint_source or resource)[:256],
                "tool": tool_name,
                "reason": (taint_reason or f"Untrusted data accessed via {tool_name}:{operation}")[:512],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
            record.taint_sources = sources[-25:]
        await db.flush()
        state = self._serialize_record(record)
        await self._cache_state(tenant_id, agent_id, session_id, state)
        return state

    async def clear_session(
        self,
        db: AsyncSession,
        agent_id: str,
        session_id: str,
        tenant_id: str = "default_tenant",
    ) -> None:
        stmt = select(SessionSecurityState).where(
            SessionSecurityState.tenant_id == tenant_id,
            SessionSecurityState.agent_id == agent_id,
            SessionSecurityState.session_id == session_id,
        )
        res = await db.execute(stmt)
        record = res.scalars().first()
        if record:
            record.tainted = False
            record.taint_level = "CLEAN"
            record.taint_sources = []
            record.tool_history = []
            record.turn_count = 0
            record.last_provenance_id = None
            await db.flush()
        client = self._get_redis()
        if client:
            try:
                await client.delete(self._redis_key(tenant_id, agent_id, session_id))
            except Exception:
                pass


session_taint_service = SessionTaintService()
