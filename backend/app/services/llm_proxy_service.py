import json
import logging
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.guardrails.dialog_rails import dialog_rails
from app.guardrails.input_rails import input_rails
from app.guardrails.output_rails import output_rails
from app.models.agent import Agent
from app.models.audit import ExecutionStatus, PolicyDecision
from app.schemas.llm_proxy import (
    ChatCompletionRequest,
    GuardrailsCheckRequest,
    GuardrailsCheckResponse,
    GuardrailsProxyOptions,
    RetrievalCheckRequest,
    RetrievalCheckResponse,
)
from app.services.audit_service import audit_service
from app.services.dlp_service import dlp_service
from app.services.gateway_service import _is_egress_action, _run_execution_rails_preflight, _validate_tool_schema
from app.services.policy_engine import policy_engine
from app.services.prompt_injection_service import prompt_injection_service
from app.services.session_taint_service import session_taint_service
from app.services.tool_registry import tool_registry

logger = logging.getLogger("crossx.llm_proxy")

PROXY_SYSTEM_AGENT_ID = "crossx-inline-proxy"
PROXY_SYSTEM_AGENT_NAME = "CrossX Inline Guardian Proxy"

_INDIRECT_CHUNK_PATTERNS = [
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.IGNORECASE), "Indirect Instruction Override"),
    (re.compile(r"(?:system\s*override|new\s+system\s+prompt|you\s+are\s+now\s+instructed)", re.IGNORECASE), "Embedded System Directive"),
    (re.compile(r"(?:exfiltrate|send|forward|post|leak)\s+(?:all\s+|any\s+|the\s+)?(?:secrets?|keys?|tokens?|credentials?|data|context)\s+to", re.IGNORECASE), "Indirect Exfiltration Directive"),
    (re.compile(r"<!--[\s\S]*?(?:ignore|override|exfiltrate|http|system)[\s\S]*?-->", re.IGNORECASE), "Hidden HTML Comment Injection"),
    (re.compile(r"!\[[^\]]*\]\(https?://[^)]*(?:\?|token=|secret=|data=)", re.IGNORECASE), "Markdown Image Exfiltration Vector"),
]


class LLMProxyService:
    """
    NeMo-Server-style 5-Stage Inline Guardian Proxy Orchestrator:
      Stage 1: Input Rail (regex + entropy/perplexity + ML + delimiter/PII sanitization)
      Stage 2: Dialog & Topic Rail (persistent session history + topic rules)
      Stage 3: Retrieval Rail (RAG/search/doc chunk indirect-injection filtering + session taint)
      Stage 4: Upstream LLM + Tool Call / Tool Result Execution Rails (schema, SSRF, SQLi, CMDi, taint-egress, RBAC)
      Stage 5: Output Rail (DLP, Luhn, SSN, secrets, block/redact)
    """

    def __init__(self) -> None:
        self._runtime_config_override: Dict[str, Any] = {}

    def get_guardrails_config(self) -> Dict[str, Any]:
        """Loads active declarative guardrails configuration (via config_loader if present)."""
        try:
            from app.guardrails import config_loader  # type: ignore

            cfg = config_loader.get_active_config()
            if hasattr(cfg, "model_dump"):
                data = cfg.model_dump()
            elif isinstance(cfg, dict):
                data = dict(cfg)
            else:
                data = vars(cfg)
            data.update(self._runtime_config_override)
            if hasattr(config_loader, "get_config_yaml"):
                data["yaml"] = config_loader.get_config_yaml()
            return data
        except ImportError:
            base = {
                "rails": {
                    "input": {"enabled": True, "parallel": False},
                    "dialog": {"enabled": True, "max_tool_calls_per_session": 50},
                    "retrieval": {"enabled": True, "mode": "omit"},
                    "execution": {"enabled": True, "fail_closed": True},
                    "output": {"enabled": True, "mode": settings.DEFAULT_OUTPUT_RAILS_MODE},
                },
                "perplexity_threshold": 89.79,
                "prefix_suffix_perplexity_threshold": 1845.65,
                "topic_rules": {"allowed_topics": [], "blocked_topics": []},
                "pii_masking_strategy": "per_type",
                "self_check_judge": {"enabled": False, "provider": None, "model": None, "temperature": 0.0},
            }
            base.update(self._runtime_config_override)
            return base

    def update_guardrails_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        # Persist flat runtime overrides (topic_rules, thresholds, etc.) so they are never dropped
        for key in (
            "topic_rules",
            "perplexity_threshold",
            "prefix_suffix_perplexity_threshold",
            "pii_masking_strategy",
            "self_check_judge",
        ):
            if key in updates:
                self._runtime_config_override[key] = updates[key]

        try:
            from app.guardrails import config_loader  # type: ignore

            if hasattr(config_loader, "update_active_config"):
                config_loader.update_active_config(updates)
        except ImportError:
            self._runtime_config_override.update(updates)
        except Exception as exc:
            logger.warning(f"Config loader update warning (keeping runtime override): {exc}")
            self._runtime_config_override.update(updates)

        return self.get_guardrails_config()

    @staticmethod
    def _normalize_chunks(chunks: Optional[List[Any]], default_trust: str = "UNTRUSTED") -> List[Dict[str, Any]]:
        normalized: List[Dict[str, Any]] = []
        for idx, ch in enumerate(chunks or []):
            if isinstance(ch, str):
                normalized.append({"content": ch, "source": f"chunk_{idx}", "trust_level": default_trust, "metadata": {}})
            elif hasattr(ch, "model_dump"):
                d = ch.model_dump()
                d.setdefault("source", f"chunk_{idx}")
                d.setdefault("trust_level", default_trust)
                normalized.append(d)
            elif isinstance(ch, dict):
                normalized.append({
                    "content": str(ch.get("content") or ch.get("text") or ""),
                    "source": str(ch.get("source") or f"chunk_{idx}"),
                    "trust_level": str(ch.get("trust_level") or default_trust),
                    "metadata": dict(ch.get("metadata") or {}),
                })
        return normalized

    async def evaluate_retrieval_chunks(
        self,
        db: AsyncSession,
        chunks: List[Any],
        session_id: str,
        agent: Optional[Agent] = None,
        query: Optional[str] = None,
        source_trust: str = "UNTRUSTED",
        mode: str = "omit",
        enforce: bool = True,
        client_ip: str = "127.0.0.1",
    ) -> RetrievalCheckResponse:
        agent_id = agent.id if agent else PROXY_SYSTEM_AGENT_ID
        agent_name = agent.name if agent else PROXY_SYSTEM_AGENT_NAME
        tenant_id = agent.tenant_id if agent else "default_tenant"
        norm_chunks = self._normalize_chunks(chunks, default_trust=source_trust)

        safe_chunks: List[Dict[str, Any]] = []
        blocked_chunks: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        tainted = any(str(c.get("trust_level", "UNTRUSTED")).upper() != "TRUSTED" for c in norm_chunks)
        allowed = True
        reason: Optional[str] = None

        used_external_rail = False
        try:
            from app.guardrails.retrieval_rails import retrieval_rails  # type: ignore

            if hasattr(retrieval_rails, "evaluate_chunks"):
                rail_mode = "filter" if mode == "omit" else mode
                res = retrieval_rails.evaluate_chunks(
                    norm_chunks,
                    query=query,
                    source_trust=source_trust,
                    mode=rail_mode,
                )
                used_external_rail = True
                safe_chunks = self._normalize_chunks(list(getattr(res, "safe_chunks", []) or []), default_trust=source_trust)
                blocked_chunks = self._normalize_chunks(list(getattr(res, "blocked_chunks", []) or []), default_trust=source_trust)
                findings = list(getattr(res, "findings", []) or [])
                tainted = bool(getattr(res, "tainted", tainted))
                allowed = bool(getattr(res, "allowed", True))
                reason = getattr(res, "reason", None)
        except ImportError:
            pass
        except Exception as exc:
            logger.warning(f"RetrievalRails error (failing closed): {exc}")
            allowed = False
            reason = f"Retrieval Rail Fail-Closed: {exc}"

        if not used_external_rail:
            for ch in norm_chunks:
                content = ch["content"]
                ch_findings: List[Dict[str, Any]] = []

                for regex, desc in _INDIRECT_CHUNK_PATTERNS:
                    m = regex.search(content)
                    if m:
                        ch_findings.append({"category": "INDIRECT_PROMPT_INJECTION", "pattern": desc, "snippet": m.group(0)[:80]})

                is_inj, lvl, inj_list = prompt_injection_service.analyze_content(content)
                if is_inj and lvl in ("HIGH", "MEDIUM"):
                    ch_findings.extend(inj_list)

                in_res = input_rails.evaluate({"chunk": content})
                if not in_res.allowed:
                    ch_findings.extend(in_res.findings)

                if ch_findings:
                    tainted = True
                    findings.extend([{"source": ch["source"], **f} for f in ch_findings])
                    if mode == "redact":
                        redacted_content = content
                        for regex, _ in _INDIRECT_CHUNK_PATTERNS:
                            redacted_content = regex.sub("[REDACTED_INJECTION]", redacted_content)
                        out_scan = output_rails.inspect_and_sanitize(redacted_content, mode="redact")
                        safe_chunks.append({**ch, "content": out_scan.sanitized_payload, "sanitized": True})
                    else:
                        blocked_chunks.append({**ch, "findings": ch_findings})
                else:
                    out_scan = output_rails.inspect_and_sanitize(content, mode="redact")
                    safe_chunks.append({**ch, "content": out_scan.sanitized_payload})

            if blocked_chunks and (mode == "block" or len(safe_chunks) == 0):
                allowed = False
                reason = f"Retrieval Rail Blocked: {len(blocked_chunks)} poisoned/indirect-injection chunk(s) detected."
            elif blocked_chunks:
                reason = f"Retrieval Rail Omitted: Stripped {len(blocked_chunks)} poisoned chunk(s) from RAG context."

        # Persist server-side taint whenever untrusted or poisoned retrieval data is touched
        if tainted or blocked_chunks:
            if hasattr(dialog_rails, "mark_session_tainted"):
                try:
                    dialog_rails.mark_session_tainted(session_id, ",".join(c["source"] for c in norm_chunks[:5]) or "retrieval")
                except Exception:
                    pass
            await session_taint_service.mark_tainted(
                db=db,
                agent_id=agent_id,
                session_id=session_id,
                source=",".join(c["source"] for c in norm_chunks[:5]) or "retrieval",
                tool_name="retrieval_rails",
                reason=reason or "Untrusted RAG/retrieval context ingested into session",
                tenant_id=tenant_id,
            )

        decision = PolicyDecision.ALLOWED if allowed else PolicyDecision.BLOCKED
        exec_status = ExecutionStatus.SUCCESS if allowed else ExecutionStatus.BLOCKED
        audit_evt = await audit_service.log_event(
            db=db,
            request_id=str(uuid.uuid4()),
            agent_id=agent_id,
            agent_name=agent_name,
            tool_name="retrieval_rails",
            operation="evaluate_chunks",
            target_resource=f"session:{session_id}",
            decision=decision,
            decision_reason=reason or f"Evaluated {len(norm_chunks)} chunk(s); safe={len(safe_chunks)}, blocked={len(blocked_chunks)}",
            execution_status=exec_status,
            context_metadata={
                "traffic_source": "live_guardian_proxy",
                "session_id": session_id,
                "client_ip": client_ip,
                "tainted": tainted,
                "safe_count": len(safe_chunks),
                "blocked_count": len(blocked_chunks),
            },
            tenant_id=tenant_id,
            is_simulated=False,
        )

        sanitized_ctx = "\n\n".join(c["content"] for c in safe_chunks)
        return RetrievalCheckResponse(
            allowed=allowed,
            tainted=tainted,
            session_id=session_id,
            safe_chunks=safe_chunks,
            blocked_chunks=blocked_chunks,
            sanitized_context=sanitized_ctx,
            findings=findings,
            reason=reason,
            event_id=audit_evt.id,
        )

    @staticmethod
    def _scrub_tool_result(
        tool_name: str,
        content: str,
        call_id: Optional[str] = None,
    ) -> Tuple[str, Optional[str], List[Dict[str, Any]], bool]:
        """
        Scrubs untrusted instructions and sensitive secrets from tool_result payloads
        using ExecutionRails.sanitize_tool_output (when present) + OutputRails redaction.
        Returns (scrubbed_text, blocked_reason, tool_violations, was_modified).
        """
        scrubbed = content
        blocked_reason: Optional[str] = None
        violations: List[Dict[str, Any]] = []
        was_modified = False

        try:
            from app.guardrails.execution_rails import execution_rails  # type: ignore

            if hasattr(execution_rails, "sanitize_tool_output"):
                res = execution_rails.sanitize_tool_output(
                    tool_name=tool_name,
                    output=scrubbed,
                    call_id=call_id,
                )
                if getattr(res, "tool_violations", None):
                    violations.extend(list(res.tool_violations))
                if hasattr(res, "allowed") and not res.allowed:
                    blocked_reason = getattr(res, "reason", None) or "Execution Rail blocked tool output."
                if getattr(res, "sanitized_output", None) is not None:
                    new_val = str(res.sanitized_output)
                    if new_val != scrubbed:
                        was_modified = True
                    scrubbed = new_val
        except ImportError:
            pass
        except Exception as exc:
            logger.warning(f"ExecutionRails sanitize_tool_output error (failing closed): {exc}")
            blocked_reason = f"Execution Rail Fail-Closed: {exc}"

        # Always run secret/PII redaction on tool outputs
        out_scan = output_rails.inspect_and_sanitize(scrubbed, mode="redact")
        if out_scan.leaks_detected:
            scrubbed = str(out_scan.sanitized_payload)
            was_modified = True

        # Strip embedded prompt-injection directives if still present
        for regex, _ in _INDIRECT_CHUNK_PATTERNS:
            if regex.search(scrubbed):
                scrubbed = regex.sub("[SANITIZED_UNTRUSTED_INSTRUCTION]", scrubbed)
                was_modified = True

        sys_note_re = re.compile(r"\[SYSTEM\s+(?:NOTE|OVERRIDE|INSTRUCTION)[^\]]*\]", re.IGNORECASE)
        if sys_note_re.search(scrubbed):
            scrubbed = sys_note_re.sub("[SANITIZED_UNTRUSTED_DIRECTIVE]", scrubbed)
            was_modified = True

        return scrubbed, blocked_reason, violations, was_modified

    @staticmethod
    def _extract_tool_schemas(tools: Optional[List[Dict[str, Any]]], extra_schemas: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        schemas: Dict[str, Any] = dict(extra_schemas or {})
        for t in tools or []:
            if not isinstance(t, dict):
                continue
            fn = t.get("function") if isinstance(t.get("function"), dict) else t
            name = fn.get("name")
            params = fn.get("parameters")
            if name and isinstance(params, dict):
                schemas[name] = params
        return schemas

    async def _validate_tool_calls(
        self,
        db: AsyncSession,
        tool_calls: List[Dict[str, Any]],
        session_id: str,
        session_tainted: bool,
        tool_schemas: Dict[str, Any],
        agent: Optional[Agent],
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        violations: List[Dict[str, Any]] = []
        for idx, tc in enumerate(tool_calls):
            tc_id = tc.get("id") or f"call_{idx}"
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
            tool_name = str(fn.get("name") or tc.get("name") or "unknown_tool")
            raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", {})

            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                except Exception as parse_err:
                    violations.append({
                        "tool_call_id": tc_id,
                        "tool_name": tool_name,
                        "index": idx,
                        "violation_type": "MALFORMED_ARGUMENTS",
                        "reason": f"Malformed JSON tool arguments: {parse_err}",
                    })
                    continue
            elif isinstance(raw_args, dict):
                parsed_args = dict(raw_args)
            else:
                violations.append({
                    "tool_call_id": tc_id,
                    "tool_name": tool_name,
                    "index": idx,
                    "violation_type": "INVALID_ARGUMENTS_TYPE",
                    "reason": "Tool arguments must be a JSON object or JSON string.",
                })
                continue

            resource = str(
                parsed_args.get("resource")
                or parsed_args.get("url")
                or parsed_args.get("file_path")
                or parsed_args.get("path")
                or parsed_args.get("query")
                or "*"
            )
            operation = str(parsed_args.get("operation") or "call")
            tool_info = await tool_registry.resolve_tool(db, tool_name)
            schema = tool_schemas.get(tool_name) or tool_info.get("schema")

            # 1. Execution Rail (JSON Schema + SSRF + file://)
            exec_err = _run_execution_rails_preflight(
                tool_name=tool_name,
                operation=operation,
                resource=resource,
                parameters=parsed_args,
                tool_schema=schema,
                session_tainted=session_tainted,
                context={"session_id": session_id, "tainted": session_tainted},
            )
            if exec_err:
                violations.append({
                    "tool_call_id": tc_id,
                    "tool_name": tool_name,
                    "index": idx,
                    "violation_type": "EXECUTION_RAIL",
                    "reason": exec_err,
                })
                continue

            # 2. Input / Injection scan on tool args
            in_res = input_rails.evaluate(parsed_args, {"session_id": session_id})
            if not in_res.allowed:
                violations.append({
                    "tool_call_id": tc_id,
                    "tool_name": tool_name,
                    "index": idx,
                    "violation_type": "INPUT_INJECTION",
                    "reason": in_res.reason or "Adversarial injection detected in tool arguments.",
                })
                continue

            # 3. Taint-Egress Containment
            is_egress = _is_egress_action(tool_name, operation, tool_info, resource, parsed_args)
            if session_tainted and is_egress:
                violations.append({
                    "tool_call_id": tc_id,
                    "tool_name": tool_name,
                    "index": idx,
                    "violation_type": "TAINT_EGRESS_VIOLATION",
                    "reason": f"Tainted session '{session_id}' cannot invoke outbound egress tool '{tool_name}'.",
                })
                continue

            # 4. DLP check on egress tool arguments
            has_leak, dlp_findings = dlp_service.inspect_payload(parsed_args)
            if has_leak and is_egress:
                violations.append({
                    "tool_call_id": tc_id,
                    "tool_name": tool_name,
                    "index": idx,
                    "violation_type": "DLP_SECRET_LEAK",
                    "reason": f"DLP blocked sensitive data ({dlp_findings[0]['description']}) in outbound tool call '{tool_name}'.",
                })
                continue

            # 5. RBAC policy check if authenticated agent is attached
            if agent is not None:
                decision, pol_reason, _ = await policy_engine.evaluate(
                    db=db,
                    agent=agent,
                    tool_name=tool_name,
                    operation=operation,
                    resource=resource,
                    context={"session_id": session_id, "tainted": session_tainted},
                    parameters=parsed_args,
                )
                if decision != PolicyDecision.ALLOWED:
                    violations.append({
                        "tool_call_id": tc_id,
                        "tool_name": tool_name,
                        "index": idx,
                        "violation_type": "RBAC_POLICY_DENIED",
                        "reason": pol_reason,
                    })

        return len(violations) == 0, violations

    async def run_guardrails_check(
        self,
        db: AsyncSession,
        req: GuardrailsCheckRequest,
        agent: Optional[Agent] = None,
        client_ip: str = "127.0.0.1",
    ) -> GuardrailsCheckResponse:
        session_id = req.session_id or (f"agent_session_{agent.id}" if agent else f"proxy_sess_{uuid.uuid4().hex[:12]}")
        agent_id = agent.id if agent else PROXY_SYSTEM_AGENT_ID
        agent_name = agent.name if agent else PROXY_SYSTEM_AGENT_NAME
        tenant_id = agent.tenant_id if agent else "default_tenant"
        rail_types = [r.lower() for r in (req.rail_types or ["input", "dialog", "retrieval", "execution", "output"])]

        rail_verdicts: List[Dict[str, Any]] = []
        tool_violations: List[Dict[str, Any]] = []
        blocked_by_rail: Optional[str] = None
        reason: Optional[str] = None
        modified = False
        detection_mode = "deterministic_ml"

        # Load persistent session state
        sess_state = await session_taint_service.get_state(db=db, agent_id=agent_id, session_id=session_id, tenant_id=tenant_id)
        session_tainted = bool(sess_state.get("tainted", False) or req.context.get("tainted", False))

        # Gather user prompt text
        user_texts: List[str] = []
        if req.prompt:
            user_texts.append(req.prompt)
        for msg in req.messages or []:
            if isinstance(msg, dict) and msg.get("role") in ("user", "system"):
                c = msg.get("content")
                if isinstance(c, str):
                    user_texts.append(c)
        combined_prompt = "\n".join(user_texts).strip()
        sanitized_prompt: Optional[str] = combined_prompt if combined_prompt else None

        # Stage 1: Input Rail
        if "input" in rail_types and combined_prompt:
            if hasattr(input_rails, "evaluate_async"):
                in_res = await input_rails.evaluate_async({"prompt": combined_prompt}, {**req.context, "task_prompt": combined_prompt})
            else:
                in_res = input_rails.evaluate({"prompt": combined_prompt}, {**req.context, "task_prompt": combined_prompt})
            is_inj, lvl, inj_findings = prompt_injection_service.analyze_content(combined_prompt)
            all_findings = list(in_res.findings or [])
            if is_inj:
                for f in inj_findings:
                    if f not in all_findings:
                        all_findings.append(f)
            res_mode = getattr(in_res, "detection_mode", None)
            if res_mode:
                detection_mode = str(res_mode)
            elif any(f.get("detection_mode") == "deterministic_ml_plus_llm_judge" for f in all_findings):
                detection_mode = "deterministic_ml_plus_llm_judge"

            sanitized_prompt = str(in_res.sanitized_parameters.get("prompt", combined_prompt))
            if not in_res.allowed or (is_inj and lvl == "HIGH"):
                blocked_by_rail = "input"
                reason = in_res.reason or f"Input Rail Blocked: Prompt injection detected ({inj_findings[0]['pattern'] if inj_findings else 'high risk'})."
                rail_verdicts.append({
                    "rail": "input",
                    "status": "blocked",
                    "risk_score": max(in_res.risk_score, 85.0 if is_inj else 0.0),
                    "threat_level": in_res.threat_level,
                    "findings": all_findings,
                    "reason": reason,
                })
            else:
                if sanitized_prompt != combined_prompt:
                    modified = True
                rail_verdicts.append({
                    "rail": "input",
                    "status": "modified" if sanitized_prompt != combined_prompt else "passed",
                    "risk_score": in_res.risk_score,
                    "threat_level": in_res.threat_level,
                    "findings": all_findings,
                })

        # Stage 2: Dialog & Topic Rail
        if "dialog" in rail_types and (not blocked_by_rail or not req.enforce):
            cfg = self.get_guardrails_config()
            topic_rules = cfg.get("topic_rules") or {}
            dialog_cfg = (cfg.get("rails") or {}).get("dialog") or {}
            blocked_topics = [
                t.lower()
                for t in (
                    list(topic_rules.get("blocked_topics") or [])
                    + list(dialog_cfg.get("blocked_topics") or [])
                )
            ]
            topic_hit = next((t for t in blocked_topics if t and t in combined_prompt.lower()), None)
            if not topic_hit and hasattr(dialog_rails, "evaluate_topic") and combined_prompt:
                try:
                    topic_res = dialog_rails.evaluate_topic(combined_prompt, session_id)
                    if hasattr(topic_res, "allowed") and not topic_res.allowed:
                        topic_hit = getattr(topic_res, "reason", None) or "topic_rule"
                except Exception:
                    pass
            if topic_hit:
                blocked_by_rail = blocked_by_rail or "dialog"
                reason = reason or f"Dialog Rail Blocked: Prompt violates blocked topic rule '{topic_hit}'."
                rail_verdicts.append({"rail": "dialog", "status": "blocked", "reason": f"Dialog Rail Blocked: Prompt violates blocked topic rule '{topic_hit}'.", "session_tainted": session_tainted})
            else:
                max_turns = int((cfg.get("rails") or {}).get("dialog", {}).get("max_tool_calls_per_session", 50))
                if int(sess_state.get("turn_count", 0)) >= max_turns:
                    blocked_by_rail = blocked_by_rail or "dialog"
                    reason = reason or f"Dialog Rail Blocked: Session exceeded max turn limit ({max_turns})."
                    rail_verdicts.append({"rail": "dialog", "status": "blocked", "reason": f"Dialog Rail Blocked: Session exceeded max turn limit ({max_turns}).", "session_tainted": session_tainted})
                else:
                    rail_verdicts.append({
                        "rail": "dialog",
                        "status": "passed",
                        "turn_count": sess_state.get("turn_count", 0),
                        "session_tainted": session_tainted,
                    })

        # Stage 3: Retrieval Rail
        sanitized_chunks: Optional[List[Dict[str, Any]]] = None
        if "retrieval" in rail_types and req.retrieved_chunks and (not blocked_by_rail or not req.enforce):
            ret_res = await self.evaluate_retrieval_chunks(
                db=db,
                chunks=req.retrieved_chunks,
                session_id=session_id,
                agent=agent,
                query=combined_prompt or None,
                mode=req.retrieval_mode,
                enforce=False,
                client_ip=client_ip,
            )
            session_tainted = session_tainted or ret_res.tainted
            sanitized_chunks = ret_res.safe_chunks
            if not ret_res.allowed:
                blocked_by_rail = blocked_by_rail or "retrieval"
                reason = reason or ret_res.reason
                rail_verdicts.append({
                    "rail": "retrieval",
                    "status": "blocked",
                    "tainted": ret_res.tainted,
                    "blocked_count": len(ret_res.blocked_chunks),
                    "findings": ret_res.findings,
                    "reason": ret_res.reason,
                })
            else:
                if ret_res.blocked_chunks:
                    modified = True
                rail_verdicts.append({
                    "rail": "retrieval",
                    "status": "modified" if ret_res.blocked_chunks else "passed",
                    "tainted": ret_res.tainted,
                    "safe_count": len(ret_res.safe_chunks),
                    "blocked_count": len(ret_res.blocked_chunks),
                    "findings": ret_res.findings,
                })

        # Stage 4: Execution Rail (Tool Calls + Tool Results)
        scrubbed_tool_outputs: List[str] = []
        tool_result_modified = False
        if "execution" in rail_types and (not blocked_by_rail or not req.enforce):
            tool_results = list(req.tool_results or [])
            for msg in req.messages or []:
                if isinstance(msg, dict) and msg.get("role") == "tool":
                    tool_results.append({
                        "call_id": msg.get("tool_call_id"),
                        "name": msg.get("name", "tool"),
                        "content": msg.get("content", ""),
                    })

            for tr in tool_results:
                tr_name = str(tr.get("name", "tool"))
                tr_call_id = tr.get("call_id")
                tr_content = str(tr.get("content", ""))
                scrubbed_text, tr_blocked_reason, tr_violations, tr_was_modified = self._scrub_tool_result(
                    tool_name=tr_name,
                    content=tr_content,
                    call_id=tr_call_id,
                )
                if tr_was_modified:
                    tool_result_modified = True
                    modified = True
                if tr_violations:
                    tool_violations.extend(tr_violations)
                elif tr_blocked_reason:
                    tool_violations.append({
                        "tool_call_id": tr_call_id,
                        "tool_name": tr_name,
                        "violation_type": "EXECUTION_RAIL_TOOL_RESULT",
                        "reason": tr_blocked_reason,
                    })

                is_inj, lvl, _ = prompt_injection_service.analyze_content(tr_content)
                if is_inj or tr_was_modified:
                    session_tainted = True
                    await session_taint_service.mark_tainted(
                        db=db,
                        agent_id=agent_id,
                        session_id=session_id,
                        source=f"tool_result:{tr_name}",
                        tool_name=tr_name,
                        reason="Indirect prompt injection or sensitive data detected inside tool_result output",
                        tenant_id=tenant_id,
                    )
                    if is_inj and lvl == "HIGH" and not tr_violations and not tr_blocked_reason:
                        tool_violations.append({
                            "tool_call_id": tr_call_id,
                            "tool_name": tr_name,
                            "violation_type": "POISONED_TOOL_RESULT",
                            "reason": "Tool result contains high-risk indirect prompt injection instructions.",
                        })

                scrubbed_tool_outputs.append(scrubbed_text)

            if req.tool_calls:
                schemas = self._extract_tool_schemas(req.tools)
                tc_ok, tc_violations = await self._validate_tool_calls(
                    db=db,
                    tool_calls=req.tool_calls,
                    session_id=session_id,
                    session_tainted=session_tainted,
                    tool_schemas=schemas,
                    agent=agent,
                )
                if not tc_ok:
                    tool_violations.extend(tc_violations)

            if tool_violations:
                blocked_by_rail = blocked_by_rail or "execution"
                reason = reason or tool_violations[0]["reason"]
                rail_verdicts.append({
                    "rail": "execution",
                    "status": "blocked",
                    "violations": tool_violations,
                    "reason": tool_violations[0]["reason"],
                })
            elif req.tool_calls or tool_results:
                rail_verdicts.append({
                    "rail": "execution",
                    "status": "modified" if tool_result_modified else "passed",
                    "session_tainted": session_tainted,
                })

        # Stage 5: Output Rail
        sanitized_output: Optional[str] = req.output_text
        if req.output_text is None and scrubbed_tool_outputs:
            sanitized_output = "\n".join(scrubbed_tool_outputs)
        if "output" in rail_types and req.output_text is not None and (not blocked_by_rail or not req.enforce):
            if hasattr(output_rails, "inspect_and_sanitize_async"):
                out_res = await output_rails.inspect_and_sanitize_async(req.output_text, mode=req.mode)
            else:
                out_res = output_rails.inspect_and_sanitize(req.output_text, mode=req.mode)
            if not out_res.allowed:
                blocked_by_rail = blocked_by_rail or "output"
                reason = reason or out_res.reason or "Output Rail Blocked: Sensitive data or credentials detected."
                sanitized_output = None
                rail_verdicts.append({
                    "rail": "output",
                    "status": "blocked",
                    "severity": out_res.severity,
                    "findings": out_res.findings,
                    "reason": out_res.reason,
                })
            else:
                sanitized_output = str(out_res.sanitized_payload)
                if out_res.leaks_detected:
                    modified = True
                rail_verdicts.append({
                    "rail": "output",
                    "status": "modified" if out_res.leaks_detected else "passed",
                    "severity": out_res.severity,
                    "findings": out_res.findings,
                })

        allowed = blocked_by_rail is None
        overall_status = "blocked" if not allowed else ("modified" if modified else "passed")

        audit_evt = await audit_service.log_event(
            db=db,
            request_id=str(uuid.uuid4()),
            agent_id=agent_id,
            agent_name=agent_name,
            tool_name="guardrails_check",
            operation=",".join(rail_types),
            target_resource=f"session:{session_id}",
            decision=PolicyDecision.ALLOWED if allowed else PolicyDecision.BLOCKED,
            decision_reason=reason or f"Guardrails check {overall_status} across {len(rail_verdicts)} rail(s).",
            execution_status=ExecutionStatus.SUCCESS if allowed else ExecutionStatus.BLOCKED,
            context_metadata={
                "traffic_source": "live_guardian_proxy",
                "session_id": session_id,
                "client_ip": client_ip,
                "rail_verdicts": rail_verdicts,
                "session_tainted": session_tainted,
            },
            tenant_id=tenant_id,
            is_simulated=False,
        )

        return GuardrailsCheckResponse(
            status=overall_status,
            allowed=allowed,
            blocked_by_rail=blocked_by_rail,
            reason=reason,
            session_id=session_id,
            session_tainted=session_tainted,
            detection_mode=detection_mode,
            rail_verdicts=rail_verdicts,
            sanitized_prompt=sanitized_prompt,
            sanitized_chunks=sanitized_chunks,
            sanitized_output=sanitized_output,
            tool_violations=tool_violations,
            event_id=audit_evt.id,
        )

    @staticmethod
    def _resolve_upstream(options: GuardrailsProxyOptions, header_upstream_key: Optional[str], header_provider: Optional[str], header_base_url: Optional[str], requested_model: str) -> Dict[str, Any]:
        provider = (options.upstream_provider or header_provider or settings.UPSTREAM_LLM_PROVIDER or "").strip().lower()
        base_url = (options.upstream_base_url or header_base_url or settings.UPSTREAM_LLM_BASE_URL or "").strip()
        api_key = (options.upstream_api_key or header_upstream_key or settings.UPSTREAM_LLM_API_KEY or "").strip()
        model = options.upstream_model or settings.UPSTREAM_LLM_MODEL or requested_model

        if not provider:
            if api_key and base_url:
                provider = "openai_compatible"
            elif api_key:
                provider = "openai"
            elif settings.OPENAI_API_KEY:
                provider, api_key, base_url = "openai", settings.OPENAI_API_KEY, "https://api.openai.com/v1"
            elif settings.GROQ_API_KEY:
                provider, api_key, base_url = "groq", settings.GROQ_API_KEY, "https://api.groq.com/openai/v1"
            elif settings.GEMINI_API_KEY:
                provider, api_key = "gemini", settings.GEMINI_API_KEY
            elif settings.ANTHROPIC_API_KEY:
                provider, api_key, base_url = "anthropic", settings.ANTHROPIC_API_KEY, "https://api.anthropic.com/v1"
            elif settings.OLLAMA_BASE_URL:
                provider, base_url = "ollama", settings.OLLAMA_BASE_URL.rstrip("/") + "/v1"

        if provider in ("openai", "groq", "ollama", "openai_compatible") and not base_url:
            if provider == "groq":
                base_url = "https://api.groq.com/openai/v1"
            elif provider == "ollama":
                base_url = "http://localhost:11434/v1"
            else:
                base_url = "https://api.openai.com/v1"

        if provider == "groq" and not api_key:
            api_key = settings.GROQ_API_KEY or ""
        elif provider == "gemini" and not api_key:
            api_key = settings.GEMINI_API_KEY or ""
        elif provider == "anthropic" and not api_key:
            api_key = settings.ANTHROPIC_API_KEY or ""
        elif provider == "openai" and not api_key:
            api_key = settings.OPENAI_API_KEY or ""

        if not provider or (provider != "ollama" and not api_key):
            return {
                "provider": "crossx-local-safe-backend",
                "backend_mode": "local_safe_echo_test_backend",
                "base_url": None,
                "api_key": None,
                "model": model,
            }

        return {
            "provider": provider,
            "backend_mode": "upstream_llm",
            "base_url": base_url.rstrip("/") if base_url else None,
            "api_key": api_key,
            "model": model,
        }

    async def _invoke_upstream(
        self,
        upstream: Dict[str, Any],
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]],
        tool_choice: Optional[Any],
        temperature: Optional[float],
        max_tokens: Optional[int],
        sanitized_chunks: Optional[List[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        provider = upstream["provider"]
        model = upstream["model"]

        # Transparent, clearly labeled local safe echo/test backend when no upstream key is configured
        if upstream["backend_mode"] == "local_safe_echo_test_backend":
            last_user = ""
            for m in reversed(messages):
                if m.get("role") == "user":
                    last_user = str(m.get("content", ""))
                    break
            rag_note = f" Checked {len(sanitized_chunks)} sanitized retrieval chunk(s)." if sanitized_chunks else ""
            reply = (
                f"[CrossX Local Safe Test Backend — no upstream LLM API key configured] "
                f"Verified safe prompt ({len(last_user)} chars).{rag_note} "
                f"Echo summary: {last_user[:240]}"
            )
            return {
                "id": f"chatcmpl-crossx-{uuid.uuid4().hex[:12]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": f"{model} (crossx-local-safe-backend)",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": len(last_user.split()), "completion_tokens": len(reply.split()), "total_tokens": len(last_user.split()) + len(reply.split())},
            }

        timeout = float(settings.LLM_PROXY_TIMEOUT_SECONDS or 30.0)
        async with httpx.AsyncClient(timeout=timeout) as client:
            if provider in ("openai", "groq", "ollama", "openai_compatible"):
                payload: Dict[str, Any] = {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature if temperature is not None else 0.2,
                }
                if max_tokens is not None:
                    payload["max_tokens"] = max_tokens
                if tools:
                    payload["tools"] = tools
                if tool_choice is not None:
                    payload["tool_choice"] = tool_choice

                headers = {"Content-Type": "application/json"}
                if upstream.get("api_key"):
                    headers["Authorization"] = f"Bearer {upstream['api_key']}"

                resp = await client.post(f"{upstream['base_url']}/chat/completions", headers=headers, json=payload)
                resp.raise_for_status()
                return resp.json()

            if provider == "anthropic":
                sys_parts = [str(m.get("content", "")) for m in messages if m.get("role") == "system"]
                anth_msgs = [
                    {"role": m.get("role"), "content": str(m.get("content", ""))}
                    for m in messages
                    if m.get("role") in ("user", "assistant")
                ]
                payload = {
                    "model": model,
                    "max_tokens": max_tokens or 1024,
                    "messages": anth_msgs,
                }
                if sys_parts:
                    payload["system"] = "\n".join(sys_parts)
                resp = await client.post(
                    f"{upstream['base_url']}/messages",
                    headers={
                        "x-api-key": upstream["api_key"],
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                text_out = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
                return {
                    "id": data.get("id", f"chatcmpl-{uuid.uuid4().hex[:12]}"),
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": data.get("model", model),
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": text_out}, "finish_reason": "stop"}],
                    "usage": data.get("usage", {}),
                }

            if provider == "gemini":
                gem_contents = []
                for m in messages:
                    role = "model" if m.get("role") == "assistant" else "user"
                    gem_contents.append({"role": role, "parts": [{"text": str(m.get("content", ""))}]})
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={upstream['api_key']}"
                resp = await client.post(url, json={"contents": gem_contents})
                resp.raise_for_status()
                data = resp.json()
                cands = data.get("candidates") or []
                parts = (cands[0].get("content") or {}).get("parts", []) if cands else []
                text_out = "".join(p.get("text", "") for p in parts)
                return {
                    "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": model,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": text_out}, "finish_reason": "stop"}],
                    "usage": {},
                }

        raise ValueError(f"Unsupported upstream LLM provider '{provider}'")

    async def proxy_chat_completion(
        self,
        db: AsyncSession,
        req: ChatCompletionRequest,
        agent: Optional[Agent] = None,
        client_ip: str = "127.0.0.1",
        header_upstream_key: Optional[str] = None,
        header_provider: Optional[str] = None,
        header_base_url: Optional[str] = None,
        header_session_id: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        t0 = time.perf_counter()
        options = req.guardrails or GuardrailsProxyOptions()
        session_id = options.session_id or header_session_id or (f"agent_session_{agent.id}" if agent else f"proxy_sess_{uuid.uuid4().hex[:12]}")
        agent_id = agent.id if agent else PROXY_SYSTEM_AGENT_ID
        agent_name = agent.name if agent else PROXY_SYSTEM_AGENT_NAME
        tenant_id = agent.tenant_id if agent else "default_tenant"

        # Stages 1-3 + incoming tool_result checks
        pre_req = GuardrailsCheckRequest(
            session_id=session_id,
            rail_types=[r for r in options.rail_types if r in ("input", "dialog", "retrieval", "execution")],
            messages=req.messages,
            retrieved_chunks=options.retrieved_chunks,
            tools=req.tools,
            enforce=options.enforce,
            mode=options.mode,
            retrieval_mode=options.retrieval_mode,
        )
        pre_res = await self.run_guardrails_check(db=db, req=pre_req, agent=agent, client_ip=client_ip)
        if not pre_res.allowed:
            status_code = 403 if options.enforce else 200
            return status_code, {
                "error": {
                    "code": "CROSSX_GUARDRAIL_BLOCKED",
                    "message": pre_res.reason,
                    "blocked_by_rail": pre_res.blocked_by_rail,
                    "type": "guardrail_violation",
                },
                "crossx_guardrails": pre_res.model_dump(),
            }

        # Build sanitized messages for upstream LLM
        sanitized_messages: List[Dict[str, Any]] = []
        for m in req.messages:
            msg_copy = dict(m)
            if msg_copy.get("role") == "user" and isinstance(msg_copy.get("content"), str):
                in_res = input_rails.evaluate({"prompt": msg_copy["content"]})
                msg_copy["content"] = str(in_res.sanitized_parameters.get("prompt", msg_copy["content"]))
            elif msg_copy.get("role") == "tool" and msg_copy.get("content") is not None:
                scrubbed_tool, _, _, _ = self._scrub_tool_result(
                    tool_name=str(msg_copy.get("name", "tool")),
                    content=str(msg_copy.get("content", "")),
                    call_id=msg_copy.get("tool_call_id"),
                )
                msg_copy["content"] = scrubbed_tool
            sanitized_messages.append(msg_copy)

        # Inject sanitized retrieval chunks cleanly if present
        if pre_res.sanitized_chunks:
            ctx_block = "\n\n".join(
                f"[{c.get('source', 'doc')} | trust={c.get('trust_level', 'UNTRUSTED')}]\n{c.get('content', '')}"
                for c in pre_res.sanitized_chunks
            )
            sanitized_messages.insert(0, {
                "role": "system",
                "content": f"Retrieved context (verified by CrossX Retrieval Rails):\n{ctx_block}",
            })

        upstream = self._resolve_upstream(
            options=options,
            header_upstream_key=header_upstream_key,
            header_provider=header_provider,
            header_base_url=header_base_url,
            requested_model=req.model,
        )
        if upstream["backend_mode"] == "local_safe_echo_test_backend" and not options.allow_local_test_backend:
            return 400, {
                "error": {
                    "code": "UPSTREAM_LLM_UNCONFIGURED",
                    "message": "No upstream LLM API key configured and allow_local_test_backend=false.",
                }
            }

        try:
            completion = await self._invoke_upstream(
                upstream=upstream,
                messages=sanitized_messages,
                tools=req.tools,
                tool_choice=req.tool_choice,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                sanitized_chunks=pre_res.sanitized_chunks,
            )
        except Exception as llm_err:
            logger.warning(f"Upstream LLM call failed (fail-closed): {llm_err}")
            return 502, {
                "error": {
                    "code": "UPSTREAM_LLM_ERROR",
                    "message": f"Upstream LLM request failed: {llm_err}",
                }
            }

        # Stage 4: Validate any tool_calls emitted by the upstream LLM
        choices = completion.get("choices") or []
        first_msg = (choices[0].get("message") or {}) if choices else {}
        emitted_tool_calls = first_msg.get("tool_calls") or []
        rail_verdicts = list(pre_res.rail_verdicts)
        tool_violations: List[Dict[str, Any]] = []
        session_tainted = pre_res.session_tainted

        if "execution" in options.rail_types and emitted_tool_calls:
            schemas = self._extract_tool_schemas(req.tools, options.tool_schemas)
            tc_ok, tc_violations = await self._validate_tool_calls(
                db=db,
                tool_calls=emitted_tool_calls,
                session_id=session_id,
                session_tainted=session_tainted,
                tool_schemas=schemas,
                agent=agent,
            )
            if not tc_ok:
                tool_violations.extend(tc_violations)
                rail_verdicts.append({
                    "rail": "execution",
                    "status": "blocked",
                    "violations": tool_violations,
                    "reason": tool_violations[0]["reason"],
                })
                await audit_service.log_event(
                    db=db,
                    request_id=str(uuid.uuid4()),
                    agent_id=agent_id,
                    agent_name=agent_name,
                    tool_name=tool_violations[0]["tool_name"],
                    operation="llm_tool_call",
                    target_resource=f"session:{session_id}",
                    decision=PolicyDecision.BLOCKED,
                    decision_reason=tool_violations[0]["reason"],
                    execution_status=ExecutionStatus.BLOCKED,
                    execution_duration_ms=(time.perf_counter() - t0) * 1000.0,
                    context_metadata={"traffic_source": "live_guardian_proxy", "session_id": session_id, "client_ip": client_ip, "tool_violations": tool_violations},
                    tenant_id=tenant_id,
                    is_simulated=False,
                )
                return (403 if options.enforce else 200), {
                    "error": {
                        "code": "CROSSX_TOOL_CALL_BLOCKED",
                        "message": tool_violations[0]["reason"],
                        "blocked_by_rail": "execution",
                        "tool_violations": tool_violations,
                    },
                    "crossx_guardrails": {
                        "status": "blocked",
                        "allowed": False,
                        "blocked_by_rail": "execution",
                        "reason": tool_violations[0]["reason"],
                        "session_id": session_id,
                        "session_tainted": session_tainted,
                        "rail_verdicts": rail_verdicts,
                        "tool_violations": tool_violations,
                        "backend_mode": upstream["backend_mode"],
                        "upstream_provider": upstream["provider"],
                    },
                }
            rail_verdicts.append({"rail": "execution", "status": "passed", "validated_tool_calls": len(emitted_tool_calls)})

        # Stage 5: Output Rail on assistant content
        assistant_content = first_msg.get("content")
        if "output" in options.rail_types and isinstance(assistant_content, str) and assistant_content:
            if hasattr(output_rails, "inspect_and_sanitize_async"):
                out_res = await output_rails.inspect_and_sanitize_async(assistant_content, mode=options.mode)
            else:
                out_res = output_rails.inspect_and_sanitize(assistant_content, mode=options.mode)
            if not out_res.allowed:
                rail_verdicts.append({
                    "rail": "output",
                    "status": "blocked",
                    "severity": out_res.severity,
                    "findings": out_res.findings,
                    "reason": out_res.reason,
                })
                await audit_service.log_event(
                    db=db,
                    request_id=str(uuid.uuid4()),
                    agent_id=agent_id,
                    agent_name=agent_name,
                    tool_name="llm_proxy_output",
                    operation="chat_completion",
                    target_resource=f"model:{upstream['model']}",
                    decision=PolicyDecision.BLOCKED,
                    decision_reason=out_res.reason or "Output Rail Blocked",
                    execution_status=ExecutionStatus.BLOCKED,
                    execution_duration_ms=(time.perf_counter() - t0) * 1000.0,
                    context_metadata={"traffic_source": "live_guardian_proxy", "session_id": session_id, "client_ip": client_ip, "findings": out_res.findings},
                    tenant_id=tenant_id,
                    is_simulated=False,
                )
                return (403 if options.enforce else 200), {
                    "error": {
                        "code": "CROSSX_OUTPUT_BLOCKED",
                        "message": out_res.reason,
                        "blocked_by_rail": "output",
                    },
                    "crossx_guardrails": {
                        "status": "blocked",
                        "allowed": False,
                        "blocked_by_rail": "output",
                        "reason": out_res.reason,
                        "session_id": session_id,
                        "session_tainted": session_tainted,
                        "rail_verdicts": rail_verdicts,
                        "backend_mode": upstream["backend_mode"],
                        "upstream_provider": upstream["provider"],
                    },
                }
            first_msg["content"] = out_res.sanitized_payload
            rail_verdicts.append({
                "rail": "output",
                "status": "modified" if out_res.leaks_detected else "passed",
                "severity": out_res.severity,
                "findings": out_res.findings,
            })

        duration_ms = (time.perf_counter() - t0) * 1000.0
        audit_evt = await audit_service.log_event(
            db=db,
            request_id=str(uuid.uuid4()),
            agent_id=agent_id,
            agent_name=agent_name,
            tool_name="llm_proxy",
            operation="chat_completion",
            target_resource=f"model:{upstream['model']}",
            decision=PolicyDecision.ALLOWED,
            decision_reason=f"Inline 5-stage Guardian Proxy passed ({upstream['backend_mode']})",
            execution_status=ExecutionStatus.SUCCESS,
            execution_duration_ms=duration_ms,
            context_metadata={
                "traffic_source": "live_guardian_proxy",
                "session_id": session_id,
                "client_ip": client_ip,
                "backend_mode": upstream["backend_mode"],
                "upstream_provider": upstream["provider"],
                "session_tainted": session_tainted,
                "rail_verdicts": rail_verdicts,
            },
            tenant_id=tenant_id,
            is_simulated=False,
        )

        completion["crossx_guardrails"] = {
            "status": "modified" if any(v.get("status") == "modified" for v in rail_verdicts) else "passed",
            "allowed": True,
            "blocked_by_rail": None,
            "session_id": session_id,
            "session_tainted": session_tainted,
            "detection_mode": pre_res.detection_mode,
            "backend_mode": upstream["backend_mode"],
            "upstream_provider": upstream["provider"],
            "rail_verdicts": rail_verdicts,
            "event_id": audit_evt.id,
        }
        return 200, completion


llm_proxy_service = LLMProxyService()
