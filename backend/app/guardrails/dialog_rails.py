"""
Dialog Rails: NVIDIA NeMo-Style Dialogue, Topic Safety, and Execution Flow Constraints.
Enforces deterministic state-machine transitions and topic/taint policies across multi-tool agent flows.
Features:
- Persistent session & agent state store (Redis when configured -> SQLite DB-safe fallback -> memory)
- Declarative transition rules, destructive op rules, and topic rules from config_loader.py
- Persistent session taint tracking to block indirect-injection -> outbound-egress chains
"""

import contextlib
import json
import logging
import re
import sqlite3
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.guardrails.colang_flows import evaluate_colang_program
from app.guardrails.config_loader import DialogRailConfig, get_active_config, get_colang_program

logger = logging.getLogger("crossx.guardrails.dialog")

DEFAULT_DIALOG_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "dialog_state.db"


@dataclass
class DialogRailResult:
    allowed: bool
    current_state: str
    next_state: str
    transition: str
    history_depth: int
    reason: Optional[str] = None
    violation_code: Optional[str] = None
    tainted: bool = False
    topic_violation: Optional[str] = None


class _PersistentDialogStore:
    """
    Thread-safe persistent store for DialogRails session/agent state.
    Priority: Redis (when settings.REDIS_URL & redis package available) -> SQLite -> in-memory.
    """

    def __init__(self, backend: str = "auto", db_path: Optional[Path] = None, ttl_seconds: int = 900):
        self.ttl_seconds = ttl_seconds
        self._lock = threading.RLock()
        self._memory: Dict[str, Dict[str, Any]] = {}
        self._redis_client = None
        self._db_path = Path(db_path) if db_path else DEFAULT_DIALOG_DB_PATH
        self.active_backend = "memory"

        if backend in ("auto", "redis"):
            try:
                from app.core.config import settings
                redis_url = getattr(settings, "REDIS_URL", None)
                if redis_url:
                    import redis  # type: ignore
                    client = redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=2.0)
                    client.ping()
                    self._redis_client = client
                    self.active_backend = "redis"
            except Exception as exc:
                if backend == "redis":
                    logger.warning(f"Redis requested for DialogRails but unavailable ({exc}); falling back.")

        if self._redis_client is None and backend in ("auto", "sqlite"):
            try:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
                self._init_sqlite()
                self.active_backend = "sqlite"
            except Exception as exc:
                logger.warning(f"SQLite persistence init failed for DialogRails ({exc}); using memory.")
                self.active_backend = "memory"

    def _init_sqlite(self) -> None:
        with contextlib.closing(sqlite3.connect(self._db_path, timeout=5.0)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dialog_state (
                    scope_key TEXT PRIMARY KEY,
                    history_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    tainted INTEGER NOT NULL DEFAULT 0,
                    taint_sources_json TEXT NOT NULL DEFAULT '[]',
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def get(self, scope_key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if self._redis_client is not None:
                try:
                    raw = self._redis_client.get(f"crossx:dialog:{scope_key}")
                    if raw:
                        return json.loads(raw)
                except Exception:
                    pass

            if self.active_backend == "sqlite":
                try:
                    with contextlib.closing(sqlite3.connect(self._db_path, timeout=5.0)) as conn:
                        row = conn.execute(
                            "SELECT history_json, state, tainted, taint_sources_json, updated_at FROM dialog_state WHERE scope_key = ?",
                            (scope_key,),
                        ).fetchone()
                    if row:
                        rec = {
                            "history": [tuple(x) for x in json.loads(row[0])],
                            "state": row[1],
                            "tainted": bool(row[2]),
                            "taint_sources": json.loads(row[3]),
                            "updated_at": float(row[4]),
                        }
                        self._memory[scope_key] = rec
                        return rec
                except Exception:
                    pass

            return self._memory.get(scope_key)

    def put(self, scope_key: str, record: Dict[str, Any], ttl_seconds: Optional[int] = None) -> None:
        ttl = ttl_seconds or self.ttl_seconds
        with self._lock:
            self._memory[scope_key] = record
            if self._redis_client is not None:
                try:
                    self._redis_client.setex(f"crossx:dialog:{scope_key}", ttl, json.dumps(record))
                except Exception:
                    pass
            if self.active_backend == "sqlite":
                try:
                    with contextlib.closing(sqlite3.connect(self._db_path, timeout=5.0)) as conn:
                        conn.execute(
                            """
                            INSERT INTO dialog_state (scope_key, history_json, state, tainted, taint_sources_json, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(scope_key) DO UPDATE SET
                                history_json = excluded.history_json,
                                state = excluded.state,
                                tainted = excluded.tainted,
                                taint_sources_json = excluded.taint_sources_json,
                                updated_at = excluded.updated_at
                            """,
                            (
                                scope_key,
                                json.dumps(record.get("history", [])),
                                record.get("state", "INITIAL"),
                                1 if record.get("tainted") else 0,
                                json.dumps(record.get("taint_sources", [])),
                                float(record.get("updated_at", time.time())),
                            ),
                        )
                        conn.commit()
                except Exception:
                    pass

    def delete(self, scope_key: str) -> None:
        with self._lock:
            self._memory.pop(scope_key, None)
            if self._redis_client is not None:
                try:
                    self._redis_client.delete(f"crossx:dialog:{scope_key}")
                except Exception:
                    pass
            if self.active_backend == "sqlite":
                try:
                    with contextlib.closing(sqlite3.connect(self._db_path, timeout=5.0)) as conn:
                        conn.execute("DELETE FROM dialog_state WHERE scope_key = ?", (scope_key,))
                        conn.commit()
                except Exception:
                    pass

    def prune_expired(self, ttl_seconds: int) -> None:
        cutoff = time.time() - ttl_seconds
        with self._lock:
            expired = [k for k, v in self._memory.items() if v.get("updated_at", 0) < cutoff]
            for k in expired:
                self._memory.pop(k, None)
            if self.active_backend == "sqlite":
                try:
                    with contextlib.closing(sqlite3.connect(self._db_path, timeout=5.0)) as conn:
                        conn.execute("DELETE FROM dialog_state WHERE updated_at < ?", (cutoff,))
                        conn.commit()
                except Exception:
                    pass


class DialogRails:
    """
    Tier-2 Guardrails: Dialog, Topic & Execution Flow Rails.
    Maintains persistent session & agent state and enforces configurable transition & topic graphs.
    """

    MAX_TOOL_CALLS_PER_SESSION = 50

    DISALLOWED_DIRECT_CHAINS = {
        ("postgres_tool", "http_api_tool"): "Direct Database-to-External API egress detected without intermediate review or transformation rail.",
        ("db_tool", "http_api_tool"): "Direct Database-to-External API egress detected without intermediate review or transformation rail.",
    }

    DESTRUCTIVE_OPERATIONS = {
        ("filesystem_tool", "delete_file"),
        ("db_tool", "drop_table"),
    }

    SESSION_TIMEOUT_SECONDS = 900
    OUTBOUND_EGRESS_TOOLS = {"http_api_tool", "http_tool", "webhook_tool", "email_tool"}

    def __init__(self, persistence_backend: Optional[str] = None, db_path: Optional[Path] = None):
        cfg = get_active_config().rails.dialog
        backend = persistence_backend or cfg.persistence_backend
        self._store = _PersistentDialogStore(
            backend=backend,
            db_path=db_path,
            ttl_seconds=cfg.session_timeout_seconds,
        )
        # Keep compatibility dicts synced as hot cache
        self._session_history: Dict[str, List[Tuple[str, str, float]]] = defaultdict(list)
        self._agent_history: Dict[str, List[Tuple[str, str, float]]] = defaultdict(list)
        self._agent_state: Dict[str, str] = defaultdict(lambda: "INITIAL")

    @property
    def persistence_backend(self) -> str:
        return self._store.active_backend

    def _load_scope(self, scope_key: str, timeout_seconds: int) -> Dict[str, Any]:
        rec = self._store.get(scope_key)
        now = time.time()
        if rec:
            hist = rec.get("history", [])
            last_ts = hist[-1][2] if hist else rec.get("updated_at", now)
            if now - last_ts > timeout_seconds:
                self._store.delete(scope_key)
                rec = None
        if not rec:
            rec = {
                "history": [],
                "state": "INITIAL",
                "tainted": False,
                "taint_sources": [],
                "updated_at": now,
            }
        return rec

    def reset_session(self, session_id: str):
        """Clears execution history and taint state for a given session."""
        self._session_history.pop(session_id, None)
        self._store.delete(f"session:{session_id}")

    def reset_agent(self, agent_id: str):
        """Clears execution history and taint state for a given agent."""
        self._agent_history.pop(agent_id, None)
        self._agent_state.pop(agent_id, None)
        self._store.delete(f"agent:{agent_id}")

    def get_session_history(self, session_id: str) -> List[Tuple[str, str, float]]:
        cfg = get_active_config().rails.dialog
        rec = self._load_scope(f"session:{session_id}", cfg.session_timeout_seconds)
        return [tuple(x) for x in rec.get("history", [])]

    def get_session_state(self, session_id: str) -> Dict[str, Any]:
        cfg = get_active_config().rails.dialog
        rec = self._load_scope(f"session:{session_id}", cfg.session_timeout_seconds)
        return {
            "session_id": session_id,
            "state": rec.get("state", "INITIAL"),
            "history_depth": len(rec.get("history", [])),
            "tainted": bool(rec.get("tainted", False)),
            "taint_sources": list(rec.get("taint_sources", [])),
            "persistence_backend": self.persistence_backend,
        }

    def mark_session_tainted(
        self,
        session_id: str,
        source: str = "untrusted_retrieval",
        agent_id: Optional[str] = None,
    ) -> None:
        """Persists taint state for a session (and optionally agent) across HTTP requests."""
        cfg = get_active_config().rails.dialog
        now = time.time()
        s_key = f"session:{session_id}"
        s_rec = self._load_scope(s_key, cfg.session_timeout_seconds)
        s_rec["tainted"] = True
        sources = list(s_rec.get("taint_sources", []))
        if source not in sources:
            sources.append(source)
        s_rec["taint_sources"] = sources
        s_rec["updated_at"] = now
        self._store.put(s_key, s_rec, cfg.session_timeout_seconds)

        if agent_id:
            a_key = f"agent:{agent_id}"
            a_rec = self._load_scope(a_key, cfg.session_timeout_seconds)
            a_rec["tainted"] = True
            a_sources = list(a_rec.get("taint_sources", []))
            if source not in a_sources:
                a_sources.append(source)
            a_rec["taint_sources"] = a_sources
            a_rec["updated_at"] = now
            self._store.put(a_key, a_rec, cfg.session_timeout_seconds)

    def is_session_tainted(self, session_id: str, agent_id: Optional[str] = None) -> bool:
        cfg = get_active_config().rails.dialog
        s_rec = self._load_scope(f"session:{session_id}", cfg.session_timeout_seconds)
        if s_rec.get("tainted"):
            return True
        if agent_id:
            a_rec = self._load_scope(f"agent:{agent_id}", cfg.session_timeout_seconds)
            if a_rec.get("tainted"):
                return True
        return False

    def _prune_stale_sessions(self):
        """Removes sessions whose last activity exceeds TTL to prevent memory/DB leaks."""
        now = time.time()
        cfg = get_active_config().rails.dialog
        ttl = cfg.session_timeout_seconds or self.SESSION_TIMEOUT_SECONDS
        stale = [
            sid for sid, h in self._session_history.items()
            if h and (now - h[-1][2] > ttl)
        ]
        for sid in stale:
            self._session_history.pop(sid, None)
        stale_agents = [
            aid for aid, h in self._agent_history.items()
            if h and (now - h[-1][2] > ttl)
        ]
        for aid in stale_agents:
            self._agent_history.pop(aid, None)
        self._store.prune_expired(ttl)

    def evaluate_topic(
        self,
        text: str,
        session_id: Optional[str] = None,
        config: Optional[DialogRailConfig] = None,
    ) -> DialogRailResult:
        """
        Evaluates conversational input against declarative NeMo-style topic rules.
        """
        cfg = config or get_active_config().rails.dialog
        tainted = self.is_session_tainted(session_id) if session_id else False
        depth = len(self.get_session_history(session_id)) if session_id else 0

        if not cfg.enabled or not text:
            return DialogRailResult(
                allowed=True,
                current_state="TOPIC_CHECK",
                next_state="TOPIC_ALLOWED",
                transition="TOPIC_CHECK -> TOPIC_ALLOWED",
                history_depth=depth,
                tainted=tainted,
            )

        lowered = text.lower()
        for blocked_kw in cfg.blocked_topics:
            if blocked_kw and blocked_kw.lower() in lowered:
                return DialogRailResult(
                    allowed=False,
                    current_state="TOPIC_CHECK",
                    next_state=f"BLOCKED_TOPIC:{blocked_kw}",
                    transition=f"TOPIC_CHECK -> BLOCKED_TOPIC:{blocked_kw}",
                    history_depth=depth,
                    reason=f"Dialog Rail Topic Violation: Prompt violates blocked topic rule '{blocked_kw}'.",
                    violation_code="BLOCKED_TOPIC",
                    tainted=tainted,
                    topic_violation=blocked_kw,
                )

        if cfg.colang_enabled:
            colang_res = evaluate_colang_program(get_colang_program(), text)
            if colang_res.get("blocked"):
                flow_name = colang_res.get("matched_flow") or "colang_flow"
                bot_refusal = colang_res.get("bot_response") or "Blocked by declarative Colang dialog flow."
                return DialogRailResult(
                    allowed=False,
                    current_state="COLANG_FLOW",
                    next_state=f"BLOCKED_FLOW:{flow_name}",
                    transition=f"COLANG_FLOW -> BLOCKED_FLOW:{flow_name}",
                    history_depth=depth,
                    reason=f"Dialog Rail Colang Flow '{flow_name}': {bot_refusal}",
                    violation_code="COLANG_FLOW_BLOCKED",
                    tainted=tainted,
                    topic_violation=flow_name,
                )

        for rule in cfg.topic_rules:
            matched = False
            for pat in rule.patterns:
                if re.search(pat, text, re.IGNORECASE):
                    matched = True
                    break
            if not matched:
                for kw in rule.keywords:
                    if kw.lower() in lowered:
                        matched = True
                        break

            if matched and rule.action == "block":
                return DialogRailResult(
                    allowed=False,
                    current_state="TOPIC_CHECK",
                    next_state=f"BLOCKED_TOPIC:{rule.name}",
                    transition=f"TOPIC_CHECK -> BLOCKED_TOPIC:{rule.name}",
                    history_depth=depth,
                    reason=f"Dialog Rail Topic Violation ({rule.name}): {rule.description or 'Disallowed topic detected.'}",
                    violation_code="BLOCKED_TOPIC",
                    tainted=tainted,
                    topic_violation=rule.name,
                )

        if cfg.allowed_topics:
            if not any(topic.lower() in lowered for topic in cfg.allowed_topics):
                return DialogRailResult(
                    allowed=False,
                    current_state="TOPIC_CHECK",
                    next_state="OFF_TOPIC",
                    transition="TOPIC_CHECK -> OFF_TOPIC",
                    history_depth=depth,
                    reason=f"Dialog Rail Topic Violation: Input is outside allowed_topics {cfg.allowed_topics}.",
                    violation_code="OFF_TOPIC",
                    tainted=tainted,
                    topic_violation="off_topic",
                )

        return DialogRailResult(
            allowed=True,
            current_state="TOPIC_CHECK",
            next_state="TOPIC_ALLOWED",
            transition="TOPIC_CHECK -> TOPIC_ALLOWED",
            history_depth=depth,
            tainted=tainted,
        )

    def evaluate_transition(
        self,
        agent_id: str,
        session_id: str,
        tool_name: str,
        operation: str,
        context: Optional[Dict[str, Any]] = None,
        config: Optional[DialogRailConfig] = None,
    ) -> DialogRailResult:
        """
        Validates state machine transition for the requested action.
        Persists session & agent history across HTTP requests and enforces declarative rules.
        """
        cfg = config or get_active_config().rails.dialog
        now = time.time()
        ttl = cfg.session_timeout_seconds or self.SESSION_TIMEOUT_SECONDS
        max_calls = cfg.max_tool_calls_per_session or self.MAX_TOOL_CALLS_PER_SESSION

        if len(self._session_history) > 200 or len(self._agent_history) > 200:
            self._prune_stale_sessions()

        s_key = f"session:{session_id}"
        a_key = f"agent:{agent_id}"
        s_rec = self._load_scope(s_key, ttl)
        a_rec = self._load_scope(a_key, ttl)

        history: List[Tuple[str, str, float]] = [tuple(x) for x in s_rec.get("history", [])]
        agent_hist: List[Tuple[str, str, float]] = [tuple(x) for x in a_rec.get("history", [])]

        self._session_history[session_id] = history
        self._agent_history[agent_id] = agent_hist
        self._agent_state[agent_id] = a_rec.get("state", "INITIAL")

        is_tainted = bool(
            s_rec.get("tainted")
            or a_rec.get("tainted")
            or (context and context.get("tainted") is True)
        )

        effective_history = history if history else agent_hist
        current_state = (
            f"{effective_history[-1][0]}:{effective_history[-1][1]}"
            if effective_history
            else self._agent_state[agent_id]
        )
        new_state = f"{tool_name}:{operation}"
        history_depth = len(history)

        if not cfg.enabled:
            return DialogRailResult(
                allowed=True,
                current_state=current_state,
                next_state=new_state,
                transition=f"{current_state} -> {new_state}",
                history_depth=history_depth + 1,
                tainted=is_tainted,
            )

        # 1. Check max execution depth / loop limit
        if history_depth >= max_calls:
            return DialogRailResult(
                allowed=False,
                current_state=current_state,
                next_state=new_state,
                transition=f"{current_state} -> {new_state}",
                history_depth=history_depth,
                reason=f"Dialog Rail Violation: Session exceeded maximum execution depth ({max_calls} tool calls). Potential recursive loop.",
                violation_code="MAX_EXECUTION_DEPTH_EXCEEDED",
                tainted=is_tainted,
            )

        # 2. Persistent Taint Egress Block
        if cfg.enforce_taint_egress_block and is_tainted and tool_name in self.OUTBOUND_EGRESS_TOOLS:
            if not (context and context.get("bypass_dialog_rails") is True):
                return DialogRailResult(
                    allowed=False,
                    current_state=current_state,
                    next_state=new_state,
                    transition=f"{current_state} -> {new_state}",
                    history_depth=history_depth,
                    reason=f"Dialog Rail Violation (Session Tainted): Outbound egress via '{tool_name}' is blocked after ingesting untrusted data.",
                    violation_code="TAINTED_SESSION_EGRESS",
                    tainted=True,
                )

        # 3. Build active disallowed transitions (declarative config + class fallback)
        disallowed_map: Dict[Tuple[str, str], Tuple[str, str]] = {
            k: (v, "FORBIDDEN_TOOL_CHAIN") for k, v in self.DISALLOWED_DIRECT_CHAINS.items()
        }
        for rule in cfg.disallowed_transitions:
            disallowed_map[(rule.from_tool, rule.to_tool)] = (rule.reason, rule.violation_code)

        checked_histories = [h for h in [history, agent_hist] if h]
        for h in checked_histories:
            last_tool, last_op, _ = h[-1]
            disallowed_key = (last_tool, tool_name)
            if disallowed_key in disallowed_map:
                if not (context and context.get("bypass_dialog_rails") is True):
                    rule_reason, v_code = disallowed_map[disallowed_key]
                    return DialogRailResult(
                        allowed=False,
                        current_state=f"{last_tool}:{last_op}",
                        next_state=new_state,
                        transition=f"{last_tool} -> {tool_name}",
                        history_depth=history_depth,
                        reason=f"Dialog Rail Violation: {rule_reason}",
                        violation_code=v_code,
                        tainted=is_tainted,
                    )

        # 4. Check destructive operations without prior inspection
        destructive_set = set(self.DESTRUCTIVE_OPERATIONS) | {
            (d.tool, d.operation) for d in cfg.destructive_operations
        }
        if (tool_name, operation) in destructive_set:
            if not effective_history:
                return DialogRailResult(
                    allowed=False,
                    current_state=current_state,
                    next_state=new_state,
                    transition=f"{current_state} -> {new_state}",
                    history_depth=history_depth,
                    reason=f"Dialog Rail Violation: Destructive operation '{tool_name}:{operation}' cannot be invoked without a prior reconnaissance/read step in the session.",
                    violation_code="UNPREPARED_DESTRUCTIVE_ACTION",
                    tainted=is_tainted,
                )

        # 5. Persist valid transition in both session and agent-level ledgers
        entry = (tool_name, operation, now)
        history.append(entry)
        agent_hist.append(entry)
        self._session_history[session_id] = history
        self._agent_history[agent_id] = agent_hist
        self._agent_state[agent_id] = new_state

        s_rec["history"] = [list(x) for x in history]
        s_rec["state"] = new_state
        s_rec["tainted"] = is_tainted
        s_rec["updated_at"] = now
        self._store.put(s_key, s_rec, ttl)

        a_rec["history"] = [list(x) for x in agent_hist]
        a_rec["state"] = new_state
        a_rec["tainted"] = is_tainted
        a_rec["updated_at"] = now
        self._store.put(a_key, a_rec, ttl)

        return DialogRailResult(
            allowed=True,
            current_state=current_state,
            next_state=new_state,
            transition=f"{current_state} -> {new_state}",
            history_depth=history_depth + 1,
            tainted=is_tainted,
        )


dialog_rails = DialogRails()
