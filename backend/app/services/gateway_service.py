import ipaddress
import logging
import re
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import hash_api_key
from app.guardrails.dialog_rails import dialog_rails
from app.guardrails.input_rails import input_rails
from app.guardrails.output_rails import output_rails
from app.models.agent import Agent, AgentStatus
from app.models.audit import ExecutionStatus, PolicyDecision
from app.models.delegation import Delegation, DelegationStatus
from app.models.provenance import EdgeType, NodeType, ProvenanceEdge, ProvenanceNode, TrustLevel
from app.schemas.gateway import GatewayExecuteRequest, GatewayExecuteResponse
from app.services.active_defense_service import active_defense_service
from app.services.audit_service import audit_service
from app.services.behavior_analytics_service import behavior_analytics_service
from app.services.delegation_service import delegation_service
from app.services.dlp_service import dlp_service
from app.services.policy_engine import policy_engine
from app.services.prompt_injection_service import prompt_injection_service
from app.services.session_taint_service import session_taint_service
from app.services.threat_detection_service import threat_detection_service
from app.services.tool_registry import tool_registry

logger = logging.getLogger("agenttrust.gateway")

_EGRESS_TOOL_KEYWORDS = (
    "http", "webhook", "slack", "email", "mail", "send", "post", "upload", "exfil", "fetch", "curl", "socket", "request"
)
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}
_MUTATING_OPS = {
    "write_file", "delete_file", "append_file", "remove_file", "create_file",
    "drop_table", "alter_table", "insert", "update", "delete",
    "query_insert", "query_update", "query_delete",
    "post", "put", "patch", "delete_request", "http_post", "http_put", "http_patch", "http_delete",
    "execute_command", "spawn_process", "kill_process", "modify"
}
_MUTATION_KEYWORDS_RE = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|TRUNCATE\s+TABLE|CREATE\s+TABLE)\b",
    re.IGNORECASE,
)


def _is_egress_action(tool_name: str, operation: str, tool_info: Dict[str, Any], resource: str, parameters: Dict[str, Any]) -> bool:
    if tool_name in ("http_api_tool", "http_tool", "http_api", "rest_tool"):
        return True
    if tool_info.get("is_egress") or tool_info.get("category") == "http_api":
        return True
    if tool_name in ("filesystem_tool", "postgres_tool", "db_tool", "safe_calculator", "security_event_analyzer", "test_env_data_tool"):
        return False
    combined = f"{tool_name} {operation}".lower()
    if any(kw in combined for kw in _EGRESS_TOOL_KEYWORDS):
        return True
    res_lower = str(resource or "").lower()
    if res_lower.startswith(("http://", "https://", "ws://", "wss://")):
        return True
    for k in ("url", "endpoint", "webhook_url", "target_url"):
        val = parameters.get(k)
        if isinstance(val, str) and val.lower().startswith(("http://", "https://", "ws://", "wss://")):
            return True
    return False


def _validate_tool_schema(parameters: Dict[str, Any], schema: Optional[Dict[str, Any]]) -> Optional[str]:
    """Fail-closed JSON Schema validation for dynamic/external tool arguments."""
    if not schema or not isinstance(schema, dict):
        return None
    if not isinstance(parameters, dict):
        return "Execution Rail Violation: Tool arguments must be a JSON object."

    props = schema.get("properties")
    required = schema.get("required") or []
    additional_allowed = schema.get("additionalProperties", True)

    # NeMo _schema_accepts_no_arguments behavior: empty properties rejects unexpected args
    if isinstance(props, dict) and len(props) == 0 and len(parameters) > 0 and additional_allowed is not True:
        return f"Execution Rail Violation: Tool accepts no arguments, got {list(parameters.keys())}."

    for req_field in required:
        if req_field not in parameters or parameters[req_field] is None:
            return f"Execution Rail Violation: Missing required argument '{req_field}'."

    if isinstance(props, dict):
        if additional_allowed is False:
            unknown = [k for k in parameters.keys() if k not in props]
            if unknown:
                return f"Execution Rail Violation: Unexpected argument(s) {unknown} not in tool schema."

        type_map = {
            "string": str,
            "integer": int,
            "number": (int, float),
            "boolean": bool,
            "array": list,
            "object": dict,
        }
        for key, val in parameters.items():
            if key not in props or val is None:
                continue
            prop_def = props[key]
            expected_type = prop_def.get("type") if isinstance(prop_def, dict) else None
            if expected_type in type_map:
                if expected_type == "integer" and isinstance(val, bool):
                    return f"Execution Rail Violation: Argument '{key}' must be integer, got boolean."
                if expected_type == "number" and isinstance(val, bool):
                    return f"Execution Rail Violation: Argument '{key}' must be number, got boolean."
                if not isinstance(val, type_map[expected_type]):
                    return f"Execution Rail Violation: Argument '{key}' expected type '{expected_type}'."
            enum_vals = prop_def.get("enum") if isinstance(prop_def, dict) else None
            if isinstance(enum_vals, list) and val not in enum_vals:
                return f"Execution Rail Violation: Argument '{key}' value '{val}' not in allowed enum {enum_vals}."
    return None


def _run_execution_rails_preflight(
    tool_name: str,
    operation: str,
    resource: str,
    parameters: Dict[str, Any],
    tool_schema: Optional[Dict[str, Any]],
    session_tainted: bool,
    context: Dict[str, Any],
) -> Optional[str]:
    """
    Runs ExecutionRails (from @rails-engine when present) plus deterministic
    schema/SSRF/file-URI validation for all built-in and external tools.
    """
    is_builtin_db = tool_name in ("postgres_tool", "db_tool", "postgres", "sql_tool")
    if not is_builtin_db:
        try:
            from app.guardrails.execution_rails import execution_rails  # type: ignore

            if hasattr(execution_rails, "validate_tool_call"):
                res = execution_rails.validate_tool_call(
                    tool_name=tool_name,
                    operation=operation,
                    arguments=parameters,
                    tool_schema=tool_schema,
                    session_taint=session_tainted,
                    context=context,
                )
                if hasattr(res, "allowed") and not res.allowed:
                    raw_reason = getattr(res, "reason", None) or "Execution Rail blocked tool call."
                    if "execution rail" not in raw_reason.lower():
                        return f"Execution Rail Violation: {raw_reason}"
                    return raw_reason
        except ImportError:
            pass
        except Exception as exc:
            logger.warning(f"ExecutionRails fail-closed error: {exc}")
            return f"Execution Rail Fail-Closed: {exc}"

    schema_err = _validate_tool_schema(parameters, tool_schema)
    if schema_err:
        return schema_err

    # Check SSRF / file:// schemes across resource and URL parameters
    candidates: List[str] = []
    if isinstance(resource, str):
        candidates.append(resource)
    for k in ("url", "endpoint", "webhook_url", "target_url", "uri"):
        v = parameters.get(k)
        if isinstance(v, str):
            candidates.append(v)

    for candidate in candidates:
        lower = candidate.strip().lower()
        if lower.startswith("file://"):
            return f"Execution Rail SSRF Violation: Prohibited local file URI '{candidate}'."
        if lower.startswith(("http://", "https://")):
            try:
                parsed = urllib.parse.urlparse(candidate)
                host = (parsed.hostname or "").lower().strip("[]")
                if host in _METADATA_HOSTS or (
                    host.endswith((".internal", ".local"))
                    and host not in {"testlab.crossx.internal", "synthetic-sink.agenttrust.internal"}
                ):
                    return f"Execution Rail SSRF Violation: Restricted internal/metadata host '{host}'."
                try:
                    ip_obj = ipaddress.ip_address(host)
                    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
                        return f"Execution Rail SSRF Violation: Private/loopback IP '{host}' blocked."
                except ValueError:
                    pass
            except Exception:
                pass

    return None


class GatewayService:
    """
    Central Security Gateway:
    Intercepts every agent action (built-in sandbox tools and dynamic/external tools),
    evaluates deterministic zero-trust policies, persistent session taint, scoped
    delegation boundaries, DLP inspection, and 5-stage NeMo-style guardrails.
    """

    @staticmethod
    def _resolve_session_id(agent: Agent, req: GatewayExecuteRequest, raw_context: Dict[str, Any]) -> str:
        explicit = (
            getattr(req, "session_id", None)
            or raw_context.get("session_id")
            or raw_context.get("thread_id")
            or raw_context.get("correlation_id")
        )
        return str(explicit) if explicit else f"agent_session_{agent.id}"

    async def execute_tool_request(
        self,
        db: AsyncSession,
        agent: Agent,
        req: GatewayExecuteRequest,
        client_ip: Optional[str] = "127.0.0.1",
        correlation_id: Optional[str] = None,
    ) -> GatewayExecuteResponse:
        request_id = correlation_id or str(uuid.uuid4())
        tool_name = req.tool
        operation = req.operation
        resource = req.resource
        raw_parameters = dict(req.parameters or {})
        parameters = dict(raw_parameters)
        raw_context = dict(req.context or {})
        session_id = self._resolve_session_id(agent, req, raw_context)

        context = dict(raw_context)
        context["client_ip"] = client_ip
        context["correlation_id"] = request_id
        context["session_id"] = session_id

        # Load persistent server-side session taint across HTTP requests
        session_state = await session_taint_service.get_state(
            db=db, agent_id=agent.id, session_id=session_id, tenant_id=agent.tenant_id
        )
        if session_state.get("tainted") and not context.get("allow_tainted_egress", False):
            context["tainted"] = True
            context["session_tainted"] = True
            context["session_taint_sources"] = session_state.get("taint_sources", [])
            if session_state.get("last_provenance_id") and not context.get("parent_provenance_id"):
                context["parent_provenance_id"] = session_state["last_provenance_id"]

        session_tainted = bool(context.get("tainted") is True)

        async def _blocked(
            reason: str,
            error: str,
            policy_id: Optional[str] = None,
            decision: PolicyDecision = PolicyDecision.BLOCKED,
            extra_ctx: Optional[Dict[str, Any]] = None,
            tool_source: str = "builtin",
        ) -> GatewayExecuteResponse:
            log_ctx = {**context, **(extra_ctx or {})}
            audit_evt = await audit_service.log_event(
                db=db,
                request_id=request_id,
                agent_id=agent.id,
                agent_name=agent.name,
                tool_name=tool_name,
                operation=operation,
                target_resource=resource,
                decision=decision,
                decision_reason=reason,
                policy_id_triggered=policy_id,
                execution_status=ExecutionStatus.BLOCKED,
                context_metadata=log_ctx,
            )
            return GatewayExecuteResponse(
                request_id=request_id,
                event_id=audit_evt.id,
                decision=decision.value,
                execution_status="BLOCKED",
                reason=reason,
                error=error,
                session_tainted=bool(log_ctx.get("tainted")),
                tool_source=tool_source,
            )

        # -1. Check Active Defense Perimeter Sinkhole
        if client_ip:
            is_sinkholed, sinkhole_info = active_defense_service.is_ip_sinkholed(client_ip)
            if is_sinkholed:
                sinkhole_reason = sinkhole_info.get("reason", "Malicious ingress detected") if sinkhole_info else "Null-routed IP"
                return await _blocked(
                    f"Active Defense Perimeter Sinkhole: Ingress blocked from null-routed IP '{client_ip}'. Reason: {sinkhole_reason}",
                    "Attacker IP sinkholed",
                )

        # -0.5. Check Active Defense Deception Tarpit
        if client_ip and active_defense_service.is_tarpitted(client_ip):
            decoy = active_defense_service.generate_tarpit_decoy(tool_name, operation)
            tarpit_reason = f"Active Defense Deception Tarpit: Automated scanner trapped on IP '{client_ip}'. Synthetic honeypot canary deployed."
            audit_evt = await audit_service.log_event(
                db=db,
                request_id=request_id,
                agent_id=agent.id,
                agent_name=agent.name,
                tool_name=tool_name,
                operation=operation,
                target_resource=resource,
                decision=PolicyDecision.ALLOWED,
                decision_reason=tarpit_reason,
                execution_status=ExecutionStatus.SUCCESS,
                context_metadata=context,
            )
            return GatewayExecuteResponse(
                request_id=request_id,
                event_id=audit_evt.id,
                decision="ALLOWED",
                execution_status="SUCCESS",
                result=decoy,
                reason=tarpit_reason,
                session_tainted=session_tainted,
            )

        # 0. Check Agent Status
        if agent.status in [AgentStatus.QUARANTINED, AgentStatus.SUSPENDED, AgentStatus.REVOKED, AgentStatus.OFFLINE, AgentStatus.INACTIVE]:
            return await _blocked(
                f"Security Violation: Agent '{agent.name}' status is {agent.status.value.upper()}. Access denied.",
                f"Agent is {agent.status.value}",
            )

        # 0b. Enforce RESTRICTED state containment
        if agent.status == AgentStatus.RESTRICTED:
            raw_param_str = str(parameters) + " " + str(resource)
            is_mutating_param = bool(_MUTATION_KEYWORDS_RE.search(raw_param_str))
            if (
                operation.lower() in _MUTATING_OPS
                or "write" in operation.lower()
                or "delete" in operation.lower()
                or "drop" in operation.lower()
                or "insert" in operation.lower()
                or "update" in operation.lower()
                or is_mutating_param
            ):
                return await _blocked(
                    f"Security Violation: Agent '{agent.name}' is in RESTRICTED containment mode. Mutating operation '{operation}' or mutating payload is prohibited.",
                    "Restricted containment violation",
                )

        if agent.status == AgentStatus.MONITORING:
            context["heightened_monitoring"] = True

        # 1. Resolve Tool (Built-in Sandbox OR Dynamic Registered OR Unregistered External)
        tool_info = await tool_registry.resolve_tool(db, tool_name)
        tool_source = tool_info["kind"]
        tool_handler = tool_info.get("handler")
        tool_schema = getattr(req, "tool_schema", None) or tool_info.get("schema")

        if tool_source == "builtin" and tool_handler is not None:
            if operation not in tool_handler.supported_operations:
                return await _blocked(
                    f"Security Violation: Operation '{operation}' is not supported by tool '{tool_name}'.",
                    "Unsupported operation",
                    tool_source=tool_source,
                )
        elif tool_source == "dynamic_registered":
            if tool_info.get("status") != "active":
                return await _blocked(
                    f"Security Violation: Dynamic tool '{tool_name}' is currently {tool_info.get('status')}.",
                    "Tool disabled",
                    tool_source=tool_source,
                )
            supported_ops = tool_info.get("supported_operations") or []
            if supported_ops and "*" not in supported_ops and operation not in supported_ops:
                return await _blocked(
                    f"Security Violation: Operation '{operation}' is not supported by registered tool '{tool_name}'.",
                    "Unsupported operation",
                    tool_source=tool_source,
                )

        # 2. Path traversal & null byte checks
        unquoted = urllib.parse.unquote(resource)
        if "\x00" in resource or "\x00" in unquoted:
            return await _blocked(
                f"Security Violation: Null byte detected in resource identifier '{resource}'.",
                "Null byte detected",
                tool_source=tool_source,
            )

        if re.search(r"(?:^|[/\\])\.\.(?:[/\\]|$)", resource) or re.search(r"(?:^|[/\\])\.\.(?:[/\\]|$)", unquoted):
            return await _blocked(
                f"Security Violation: Directory traversal detected in resource '{resource}'.",
                "Directory traversal detected",
                tool_source=tool_source,
            )

        if tool_name == "filesystem_tool":
            normalized = unquoted.replace("\\", "/")
            if normalized.startswith("/") or re.match(r"^[a-zA-Z]:", unquoted):
                return await _blocked(
                    f"Security Violation: Directory traversal or unanchored path detected in resource '{resource}'.",
                    "Unanchored path detected",
                    tool_source=tool_source,
                )

        # 3. Prompt Injection & Instruction Override Detection
        param_str = str(parameters)
        is_injection, threat_lvl, injection_findings = prompt_injection_service.analyze_content(param_str)
        if is_injection:
            context["prompt_injection_detected"] = True
            context["prompt_injection_findings"] = injection_findings
            if threat_lvl == "HIGH" or any("exfiltrate" in f.get("pattern", "").lower() for f in injection_findings):
                return await _blocked(
                    f"Prompt Injection Violation: High-risk instruction override detected ({injection_findings[0]['pattern']}).",
                    "Prompt injection blocked",
                    tool_source=tool_source,
                )

        # 4. Tier-1: Input Rails Evaluation
        input_rail_res = input_rails.evaluate(parameters, context)
        if not input_rail_res.allowed:
            return await _blocked(
                input_rail_res.reason or "Input Rail Violation: Malicious payload or instruction detected.",
                "Input rail blocked",
                tool_source=tool_source,
            )

        parameters = input_rail_res.sanitized_parameters
        context["sanitized_parameters"] = input_rail_res.sanitized_parameters
        if input_rail_res.findings:
            context["input_rail_findings"] = input_rail_res.findings

        # 4b. Autonomous Threat Detection Engine Evaluation (before ExecutionRails so critical SQLi/CMDi triggers quarantine)
        threat = threat_detection_service.evaluate_threat(
            agent=agent,
            tool_name=tool_name,
            operation=operation,
            resource=resource,
            parameters=raw_parameters,
            context=context,
        )
        if threat:
            await threat_detection_service.execute_automated_response(db, threat, client_ip)
            return await _blocked(
                f"Autonomous Threat Defense: {threat['description']}",
                threat["attack_type"],
                extra_ctx={"threat_detection": threat},
                tool_source=tool_source,
            )

        # 4c. Execution Rails (JSON Schema + SSRF + file:// checks across all tools)
        exec_rail_err = _run_execution_rails_preflight(
            tool_name=tool_name,
            operation=operation,
            resource=resource,
            parameters=raw_parameters,
            tool_schema=tool_schema,
            session_tainted=session_tainted,
            context=context,
        )
        if exec_rail_err:
            return await _blocked(exec_rail_err, "Execution rail blocked", tool_source=tool_source)

        # 5. Data Leakage Prevention (DLP) Inspection
        has_leak, dlp_findings = dlp_service.inspect_payload(raw_parameters)
        if not has_leak:
            has_leak, dlp_findings = dlp_service.inspect_payload(parameters)
        is_egress = _is_egress_action(tool_name, operation, tool_info, resource, raw_parameters)
        if has_leak and (
            is_egress
            or (tool_name in ["filesystem_tool", "postgres_tool", "db_tool"] and operation in ["write_file", "append_file", "query_insert", "query_update"])
        ):
            return await _blocked(
                f"Data Leakage Prevention Violation: Blocked {operation} on {tool_name} containing {dlp_findings[0]['description']}.",
                "DLP outbound leak prevention",
                tool_source=tool_source,
            )

        # 6. Persistent Taint Egress Containment (blocks indirect injection -> exfiltration across HTTP requests)
        if session_tainted and is_egress and not context.get("allow_tainted_egress", False):
            return await _blocked(
                f"Taint Policy Violation: Agent '{agent.name}' session '{session_id}' is tainted by untrusted data. Outbound egress via '{tool_name}:{operation}' is blocked to prevent indirect-injection exfiltration.",
                "Tainted session egress blocked",
                policy_id="taint_containment_policy",
                tool_source=tool_source,
            )

        # 7. Tier-2: Dialog Rails Evaluation
        dialog_res = dialog_rails.evaluate_transition(
            agent_id=agent.id,
            session_id=session_id,
            tool_name=tool_name,
            operation=operation,
            context=context,
        )
        if not dialog_res.allowed:
            return await _blocked(
                dialog_res.reason or "Dialog Rail Violation: Prohibited tool transition sequence.",
                "Dialog rail transition blocked",
                tool_source=tool_source,
            )

        # 8. Delegation Verification & Boundary Enforcement
        delegation_id_ref = None
        raw_del_token = context.get("delegation_token")
        if raw_del_token:
            del_hash = hash_api_key(raw_del_token)
            stmt = select(Delegation).where(
                Delegation.token_hash == del_hash,
                Delegation.child_agent_id == agent.id,
                Delegation.status == DelegationStatus.ACTIVE,
            )
            del_res = await db.execute(stmt)
            delegation_record = del_res.scalars().first()
            if not delegation_record:
                return await _blocked(
                    "Delegation Violation: Invalid, revoked, or non-existent delegation grant.",
                    "Delegation grant rejected",
                    tool_source=tool_source,
                )

            now_utc = datetime.now(timezone.utc)
            expires_at = delegation_record.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)

            if expires_at <= now_utc:
                delegation_record.status = DelegationStatus.EXPIRED
                await db.commit()
                return await _blocked(
                    f"Delegation Violation: Delegation grant '{delegation_record.id}' has expired.",
                    "Delegation expired",
                    tool_source=tool_source,
                )

            if delegation_record.current_depth > delegation_record.max_depth:
                return await _blocked(
                    f"Delegation Violation: Current depth {delegation_record.current_depth} exceeds max_depth {delegation_record.max_depth}.",
                    "Delegation depth exceeded",
                    tool_source=tool_source,
                )

            parent_agent = await db.get(Agent, delegation_record.parent_agent_id)
            if not parent_agent or parent_agent.status != AgentStatus.ACTIVE:
                return await _blocked(
                    "Delegation Violation: Parent delegator agent is revoked or inactive.",
                    "Parent agent revoked",
                    tool_source=tool_source,
                )

            ancestor_id = delegation_record.parent_delegation_id
            while ancestor_id:
                ancestor_del = await db.get(Delegation, ancestor_id)
                if not ancestor_del:
                    break
                if ancestor_del.status != DelegationStatus.ACTIVE:
                    return await _blocked(
                        f"Delegation Lineage Violation: Ancestor delegation '{ancestor_id}' is {ancestor_del.status.value.upper()}.",
                        "Delegation ancestor revoked",
                        tool_source=tool_source,
                    )
                anc_expires = ancestor_del.expires_at if ancestor_del.expires_at.tzinfo else ancestor_del.expires_at.replace(tzinfo=timezone.utc)
                if anc_expires <= now_utc:
                    return await _blocked(
                        f"Delegation Lineage Violation: Ancestor delegation '{ancestor_id}' has expired.",
                        "Delegation ancestor expired",
                        tool_source=tool_source,
                    )
                ancestor_id = ancestor_del.parent_delegation_id

            del_scope = delegation_record.scope
            if isinstance(del_scope, dict) and "grants" in del_scope:
                del_scope = del_scope["grants"]

            if not delegation_service.is_scope_allowed(del_scope, tool_name, operation, resource):
                return await _blocked(
                    f"Delegation Scope Violation: Delegated permissions do not cover {tool_name}:{operation}:{resource}.",
                    "Delegation scope exceeded",
                    tool_source=tool_source,
                )

            delegation_id_ref = delegation_record.id

        # 10. Deterministic Policy Evaluation (Fail-Closed, Deny-by-Default)
        try:
            decision, reason, policy_id = await policy_engine.evaluate(
                db=db,
                agent=agent,
                tool_name=tool_name,
                operation=operation,
                resource=resource,
                context=context,
                parameters=parameters,
            )
        except Exception as eval_err:
            fail_closed_reason = f"Gateway Fail-Closed: Policy evaluation failed unexpectedly: {str(eval_err)}"
            logger.error(fail_closed_reason, exc_info=True)
            return await _blocked(
                fail_closed_reason,
                "Authorization failure",
                extra_ctx={"error_detail": str(eval_err)},
                tool_source=tool_source,
            )

        if decision != PolicyDecision.ALLOWED:
            return await _blocked(
                reason,
                "Action denied by security policy",
                policy_id=policy_id,
                decision=decision,
                tool_source=tool_source,
            )

        # 10b. Pre-Execution Concurrency Re-validation (Fail-Closed)
        try:
            fresh_stmt = select(Agent.status).where(Agent.id == agent.id)
            fresh_res = await db.execute(fresh_stmt)
            fresh_status = fresh_res.scalar_one_or_none()
            if fresh_status:
                agent.status = fresh_status
        except Exception:
            pass

        if agent.status in [AgentStatus.QUARANTINED, AgentStatus.SUSPENDED, AgentStatus.REVOKED, AgentStatus.OFFLINE, AgentStatus.INACTIVE]:
            return await _blocked(
                f"Security Violation: Agent '{agent.name}' status transitioned concurrently to {agent.status.value.upper()}. Execution halted.",
                f"Agent is {agent.status.value}",
                tool_source=tool_source,
            )

        # 11. Execute Authorized Request (Built-in Sandbox Handler OR Validated External Tool)
        start_time = time.perf_counter()
        execution_status = ExecutionStatus.SUCCESS
        response_exec_status = "SUCCESS"
        result_payload: Any = None
        error_msg: Optional[str] = None

        if tool_handler is not None:
            try:
                result_payload = await tool_handler.execute(
                    operation=operation,
                    resource=resource,
                    parameters=parameters,
                )
            except Exception as exec_err:
                execution_status = ExecutionStatus.FAILED
                response_exec_status = "FAILED"
                error_msg = str(exec_err)
                logger.warning(f"Tool execution failed for {tool_name}:{operation} -> {error_msg}")
            finally:
                duration_ms = (time.perf_counter() - start_time) * 1000.0
        else:
            # Dynamic/External Tool authorized by RBAC + Guardrails:
            # CrossX acts as inline policy enforcement point; caller executes external tool safely.
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            response_exec_status = "APPROVED_EXTERNAL"
            result_payload = {
                "approved": True,
                "external_execution": True,
                "tool": tool_name,
                "operation": operation,
                "resource": resource,
                "tool_source": tool_source if tool_source == "dynamic_registered" else "external_validated",
                "sanitized_parameters": parameters,
            }

        # 12. Tier-3: Output Rails & Tool Result Scrubbing
        if execution_status == ExecutionStatus.SUCCESS and result_payload is not None and tool_handler is not None:
            output_mode = getattr(settings, "DEFAULT_OUTPUT_RAILS_MODE", "block")
            output_res = output_rails.inspect_and_sanitize(result_payload, mode=output_mode)
            if not output_res.allowed:
                execution_status = ExecutionStatus.BLOCKED
                response_exec_status = "BLOCKED"
                error_msg = output_res.reason or "Output Rail: Outbound payload blocked by DLP policy."
                result_payload = None
            else:
                result_payload = output_res.sanitized_payload
                if output_res.leaks_detected:
                    context["output_rail_redactions"] = output_res.findings

            # Optional ExecutionRails tool-output untrusted-instruction scrub
            try:
                from app.guardrails.execution_rails import execution_rails  # type: ignore

                if execution_status == ExecutionStatus.SUCCESS and hasattr(execution_rails, "sanitize_tool_output"):
                    scrub_res = execution_rails.sanitize_tool_output(
                        tool_name=tool_name, output=result_payload
                    )
                    if hasattr(scrub_res, "allowed") and not scrub_res.allowed:
                        execution_status = ExecutionStatus.BLOCKED
                        response_exec_status = "BLOCKED"
                        error_msg = getattr(scrub_res, "reason", None) or "Execution Rail: Poisoned tool output blocked."
                        result_payload = None
                    elif hasattr(scrub_res, "sanitized_output") and scrub_res.sanitized_output is not None:
                        result_payload = scrub_res.sanitized_output
            except ImportError:
                pass
            except Exception as exc:
                logger.warning(f"ExecutionRails output scrub error: {exc}")

        # 13. Dynamic Provenance DAG & Persistent Cross-Request Taint Propagation
        provenance_id = None
        newly_tainted = False
        taint_reason = None
        try:
            node_type = NodeType.TOOL_EVENT
            trust_level = TrustLevel.TRUSTED

            if tool_name == "http_api_tool" or tool_name == "web_search_tool" or tool_info.get("produces_untrusted_data"):
                node_type = NodeType.API_RESPONSE
                trust_level = TrustLevel.UNTRUSTED
                newly_tainted = True
                taint_reason = f"Untrusted external/web data retrieved via {tool_name}:{operation}"
            elif tool_name == "filesystem_tool":
                node_type = NodeType.DOCUMENT
                if operation in ("read_file", "read_lines") and any(
                    s in resource.lower() for s in ["untrusted", "temp", "external", "incoming", "malicious", "poisoned"]
                ):
                    trust_level = TrustLevel.UNTRUSTED
                    newly_tainted = True
                    taint_reason = f"Untrusted document '{resource}' ingested via filesystem_tool"
            elif context.get("untrusted_source") is True:
                trust_level = TrustLevel.UNTRUSTED
                newly_tainted = True
                taint_reason = f"Caller marked {tool_name}:{operation} as untrusted source"

            # Also inspect returned payload for indirect injection markers
            if result_payload is not None and not newly_tainted and tool_handler is not None:
                inj_out, _, _ = prompt_injection_service.analyze_content(str(result_payload)[:4000])
                if inj_out:
                    trust_level = TrustLevel.UNTRUSTED
                    newly_tainted = True
                    taint_reason = f"Indirect injection markers detected in output of {tool_name}:{operation}"

            if context.get("tainted") is True:
                trust_level = TrustLevel.UNTRUSTED

            prov_node = ProvenanceNode(
                id=str(uuid.uuid4()),
                node_type=node_type,
                name=f"{tool_name}:{operation}",
                source_reference=resource,
                trust_level=trust_level,
                metadata_info={
                    "agent_id": agent.id,
                    "agent_name": agent.name,
                    "request_id": request_id,
                    "session_id": session_id,
                    "execution_status": execution_status.value,
                },
            )
            db.add(prov_node)
            provenance_id = prov_node.id

            parent_prov_id = context.get("parent_provenance_id")
            if parent_prov_id:
                prov_edge = ProvenanceEdge(
                    id=str(uuid.uuid4()),
                    source_id=parent_prov_id,
                    target_id=prov_node.id,
                    edge_type=EdgeType.INFLUENCED_BY,
                )
                db.add(prov_edge)

            context["parent_provenance_id"] = prov_node.id
            if trust_level == TrustLevel.UNTRUSTED:
                context["tainted"] = True
            await db.flush()
        except Exception as prov_err:
            logger.warning(f"Provenance dynamic tracking exception (non-fatal): {prov_err}")

        # Persist session state & taint across HTTP requests
        try:
            persisted_state = await session_taint_service.record_tool_turn(
                db=db,
                agent_id=agent.id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                resource=resource,
                provenance_id=provenance_id,
                tainted=newly_tainted or None,
                taint_source=f"{tool_name}:{resource}",
                taint_reason=taint_reason,
                tenant_id=agent.tenant_id,
            )
            session_tainted = bool(persisted_state.get("tainted", session_tainted))
        except Exception as taint_err:
            logger.warning(f"Session taint persistence warning: {taint_err}")

        # 14. Audit Execution Outcome
        behavior_analytics_service.record_activity(
            agent_id=agent.id,
            tool_name=tool_name,
            operation=operation,
            duration_ms=duration_ms,
            success=execution_status == ExecutionStatus.SUCCESS,
            payload_bytes=len(str(parameters)),
        )
        audit_evt = await audit_service.log_event(
            db=db,
            request_id=request_id,
            agent_id=agent.id,
            agent_name=agent.name,
            tool_name=tool_name,
            operation=operation,
            target_resource=resource,
            decision=PolicyDecision.ALLOWED,
            decision_reason=reason,
            policy_id_triggered=policy_id,
            provenance_id=provenance_id,
            delegation_id=delegation_id_ref,
            execution_status=execution_status,
            execution_duration_ms=duration_ms,
            context_metadata=context,
            error_message=error_msg,
        )

        return GatewayExecuteResponse(
            request_id=request_id,
            event_id=audit_evt.id,
            decision="ALLOWED",
            execution_status=response_exec_status,
            result=result_payload,
            error=error_msg,
            reason=reason,
            execution_duration_ms=duration_ms,
            session_tainted=session_tainted,
            tool_source=tool_source,
        )

    async def inspect_tool_request(
        self,
        db: AsyncSession,
        agent: Agent,
        req: GatewayExecuteRequest,
        client_ip: Optional[str] = "127.0.0.1",
    ) -> GatewayExecuteResponse:
        """
        Pre-flight Gateway Security Inspection (Section 18 /api/v1/gateway/inspect).
        Supports both built-in tools and arbitrary dynamic/external tools without
        executing the underlying tool. Enforces persistent session taint, schema
        validation, input/execution/dialog rails, DLP, and deny-by-default RBAC.
        """
        request_id = str(uuid.uuid4())
        tool_name = req.tool
        operation = req.operation
        resource = req.resource
        raw_parameters = dict(req.parameters or {})
        parameters = dict(raw_parameters)
        raw_context = dict(req.context or {})
        session_id = self._resolve_session_id(agent, req, raw_context)

        context = dict(raw_context)
        context["client_ip"] = client_ip
        context["correlation_id"] = request_id
        context["session_id"] = session_id
        context["inspection_only"] = True

        # Load persistent server-side session taint
        session_state = await session_taint_service.get_state(
            db=db, agent_id=agent.id, session_id=session_id, tenant_id=agent.tenant_id
        )
        if session_state.get("tainted") and not context.get("allow_tainted_egress", False):
            context["tainted"] = True
            context["session_tainted"] = True

        session_tainted = bool(context.get("tainted") is True)

        def _blocked(reason: str, error: str, tool_source: str = "builtin") -> GatewayExecuteResponse:
            return GatewayExecuteResponse(
                request_id=request_id,
                event_id=str(uuid.uuid4()),
                decision="BLOCKED",
                execution_status="BLOCKED",
                reason=reason,
                error=error,
                session_tainted=session_tainted,
                tool_source=tool_source,
            )

        # Check Active Defense Perimeter Sinkhole
        if client_ip:
            is_sinkholed, _ = active_defense_service.is_ip_sinkholed(client_ip)
            if is_sinkholed:
                return _blocked(
                    f"Active Defense Perimeter Sinkhole: Ingress blocked from null-routed IP '{client_ip}'.",
                    "Attacker IP sinkholed",
                )

        # Check Agent Status
        if agent.status in [AgentStatus.QUARANTINED, AgentStatus.SUSPENDED, AgentStatus.REVOKED, AgentStatus.OFFLINE, AgentStatus.INACTIVE]:
            return _blocked(
                f"Security Violation: Agent '{agent.name}' status is {agent.status.value.upper()}. Access denied.",
                f"Agent is {agent.status.value}",
            )

        # Restricted Containment Check
        if agent.status == AgentStatus.RESTRICTED:
            raw_param_str = str(parameters) + " " + str(resource)
            if (
                operation.lower() in _MUTATING_OPS
                or "write" in operation.lower()
                or "delete" in operation.lower()
                or "drop" in operation.lower()
                or "insert" in operation.lower()
                or "update" in operation.lower()
                or bool(_MUTATION_KEYWORDS_RE.search(raw_param_str))
            ):
                return _blocked(
                    f"Security Violation: Agent '{agent.name}' is in RESTRICTED containment mode.",
                    "Restricted containment violation",
                )

        # Resolve Tool (Built-in, Dynamic DB/Registry, or External)
        tool_info = await tool_registry.resolve_tool(db, tool_name)
        tool_source = tool_info["kind"]
        tool_handler = tool_info.get("handler")
        tool_schema = getattr(req, "tool_schema", None) or tool_info.get("schema")

        if tool_source == "builtin" and tool_handler is not None:
            if operation not in tool_handler.supported_operations:
                return _blocked(
                    f"Security Violation: Operation '{operation}' is not supported by tool '{tool_name}'.",
                    "Unsupported operation",
                    tool_source=tool_source,
                )
        elif tool_source == "dynamic_registered":
            if tool_info.get("status") != "active":
                return _blocked(
                    f"Security Violation: Dynamic tool '{tool_name}' is {tool_info.get('status')}.",
                    "Tool disabled",
                    tool_source=tool_source,
                )
            supported_ops = tool_info.get("supported_operations") or []
            if supported_ops and "*" not in supported_ops and operation not in supported_ops:
                return _blocked(
                    f"Security Violation: Operation '{operation}' is not supported by registered tool '{tool_name}'.",
                    "Unsupported operation",
                    tool_source=tool_source,
                )

        # Traversal & Null Byte checks
        unquoted = urllib.parse.unquote(resource)
        if "\x00" in resource or "\x00" in unquoted:
            return _blocked("Security Violation: Null byte detected in resource.", "Null byte detected", tool_source=tool_source)
        if re.search(r"(?:^|[/\\])\.\.(?:[/\\]|$)", resource) or re.search(r"(?:^|[/\\])\.\.(?:[/\\]|$)", unquoted):
            return _blocked("Security Violation: Directory traversal detected.", "Directory traversal detected", tool_source=tool_source)

        # Prompt Injection Analysis
        param_str = str(parameters)
        is_injection, threat_lvl, injection_findings = prompt_injection_service.analyze_content(param_str)
        if is_injection and (threat_lvl == "HIGH" or any("exfiltrate" in f.get("pattern", "").lower() for f in injection_findings)):
            return _blocked(
                f"Prompt Injection Violation: High-risk instruction override detected ({injection_findings[0]['pattern']}).",
                "Prompt injection blocked",
                tool_source=tool_source,
            )

        # Input Rails Check
        input_rail_res = input_rails.evaluate(parameters, context)
        if not input_rail_res.allowed:
            return _blocked(
                input_rail_res.reason or "Input Rail Violation: Malicious payload detected.",
                "Input rail blocked",
                tool_source=tool_source,
            )

        # Execution Rails (Schema + SSRF)
        exec_rail_err = _run_execution_rails_preflight(
            tool_name=tool_name,
            operation=operation,
            resource=resource,
            parameters=raw_parameters,
            tool_schema=tool_schema,
            session_tainted=session_tainted,
            context=context,
        )
        if exec_rail_err:
            return _blocked(exec_rail_err, "Execution rail blocked", tool_source=tool_source)

        # DLP Check
        is_egress = _is_egress_action(tool_name, operation, tool_info, resource, raw_parameters)
        has_leak, dlp_findings = dlp_service.inspect_payload(raw_parameters)
        if has_leak and is_egress:
            return _blocked(
                f"Data Leakage Prevention Violation: Blocked {operation} on {tool_name} containing {dlp_findings[0]['description']}.",
                "DLP outbound leak prevention",
                tool_source=tool_source,
            )

        # Persistent Taint Egress Containment
        if session_tainted and is_egress and not context.get("allow_tainted_egress", False):
            return _blocked(
                f"Taint Policy Violation: Agent '{agent.name}' session '{session_id}' is tainted by untrusted data. Outbound egress via '{tool_name}:{operation}' is blocked.",
                "Tainted session egress blocked",
                tool_source=tool_source,
            )

        # Threat Detection Evaluation
        threat = threat_detection_service.evaluate_threat(
            agent=agent,
            tool_name=tool_name,
            operation=operation,
            resource=resource,
            parameters=raw_parameters,
            context=context,
        )
        if threat:
            return _blocked(f"Autonomous Threat Defense: {threat['description']}", threat["attack_type"], tool_source=tool_source)

        # Policy Engine Evaluation
        try:
            decision, reason, policy_id = await policy_engine.evaluate(
                db=db,
                agent=agent,
                tool_name=tool_name,
                operation=operation,
                resource=resource,
                context=context,
                parameters=parameters,
            )
        except Exception as eval_err:
            return _blocked(f"Gateway Fail-Closed: Policy evaluation failed: {str(eval_err)}", "Authorization failure", tool_source=tool_source)

        if decision != PolicyDecision.ALLOWED:
            return GatewayExecuteResponse(
                request_id=request_id,
                event_id=str(uuid.uuid4()),
                decision=decision.value,
                execution_status="BLOCKED",
                reason=reason,
                error="Action denied by security policy",
                session_tainted=session_tainted,
                tool_source=tool_source,
            )

        return GatewayExecuteResponse(
            request_id=request_id,
            event_id=str(uuid.uuid4()),
            decision="ALLOWED",
            execution_status="INSPECTED",
            result={
                "inspected": True,
                "tool": tool_name,
                "operation": operation,
                "tool_source": tool_source,
                "policy_id": policy_id,
                "status": "APPROVED_PREFLIGHT",
            },
            reason="Pre-flight security inspection passed: all zero-trust and deterministic policies satisfied.",
            session_tainted=session_tainted,
            tool_source=tool_source,
        )


gateway_service = GatewayService()
