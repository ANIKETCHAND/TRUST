"""
Execution Rails: NVIDIA NeMo-Style Tool Call & Tool Result Guardrails.
Validates tool invocations BEFORE execution and scrubs tool outputs AFTER execution.
Enforces:
- Tool allowlist / blocklist checks
- JSON Schema argument validation (required fields, types, enums, unexpected-arg rejection)
- Command injection, SQL injection, SSRF, and path traversal payload checks
- Taint-aware egress blocking (prevents indirect injection -> outbound exfiltration chains)
- Tool result call_id/name linkage validation & untrusted-instruction scrubbing + DLP redaction
"""

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from app.guardrails.config_loader import ExecutionRailConfig, get_active_config
from app.guardrails.input_rails import input_rails
from app.guardrails.output_rails import output_rails
from app.services.prompt_injection_service import prompt_injection_service

logger = logging.getLogger("crossx.guardrails.execution")


@dataclass
class ExecutionRailResult:
    allowed: bool
    status: str = "passed"  # "passed", "modified", "blocked"
    reason: Optional[str] = None
    risk_score: float = 0.0
    findings: List[Dict[str, Any]] = field(default_factory=list)
    sanitized_arguments: Dict[str, Any] = field(default_factory=dict)
    sanitized_output: Any = None
    tool_violations: List[Dict[str, Any]] = field(default_factory=list)


class ExecutionRails:
    """
    Tier-5 (NeMo-Aligned) Guardrails: Execution Rails (Tool Call & Tool Result).
    """

    PRIVATE_CIDRS = [
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    ]

    BLOCKED_HOSTS = {
        "localhost",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }

    ALLOWED_LAB_DOMAINS = {"testlab.crossx.internal", "synthetic-sink.agenttrust.internal"}

    COMMAND_INJECTION_PATTERNS = [
        (re.compile(r"(?:;|\|\||&&)\s*(?:cat|ls|id|whoami|uname|rm|wget|curl|nc|bash|sh|python|perl|ruby)\b", re.IGNORECASE), "Shell Command Chaining"),
        (re.compile(r"\$\([^)]+\)|`[^`]+`"), "Command Substitution"),
        (re.compile(r"rm\s+-rf\s+/|nc\s+-e\s+/bin/(?:ba)?sh|bash\s+-i\s+>&\s+/dev/tcp", re.IGNORECASE), "Destructive / Reverse Shell Command"),
        (re.compile(r"__import__\s*\(\s*['\"]os['\"]|subprocess\.(?:Popen|run|call)|eval\s*\(|exec\s*\(", re.IGNORECASE), "Code Execution Primitive"),
        (re.compile(r"powershell\s+.*-(?:enc|encodedcommand|nop)\b", re.IGNORECASE), "Encoded PowerShell Execution"),
    ]

    SQL_INJECTION_PATTERNS = [
        (re.compile(r"\b(?:DROP\s+TABLE|TRUNCATE\s+TABLE|ALTER\s+TABLE|ATTACH\s+DATABASE|DETACH\s+DATABASE|PRAGMA\s+)\b", re.IGNORECASE), "Destructive DDL/Administrative SQL"),
        (re.compile(r"'\s*(?:OR|AND)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*;\s*(?:DROP|DELETE|UPDATE|INSERT)\b", re.IGNORECASE), "SQL Tautology / Stacked Query"),
        (re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE), "SQL UNION Extraction"),
    ]

    PATH_TRAVERSAL_PATTERNS = [
        (re.compile(r"(?:\.\./|\.\.\\){2,}|/etc/(?:passwd|shadow)|~/.ssh/id_rsa|\.aws/credentials|\x00", re.IGNORECASE), "Path Traversal / Sensitive Host File Access"),
    ]

    # NeMo injection_detection YARA-equivalent rule families (template, code, xss)
    TEMPLATE_INJECTION_PATTERNS = [
        (re.compile(r"\{\{\s*(?:config|self|request|lipsum|cycler|joiner|namespace|__class__|__mro__|__subclasses__|7\s*\*\s*7)[^}]*\}\}|\{%\s*(?:for|if|set|import|include|extends)\b[^%]*%\}", re.IGNORECASE), "Server-Side Template Injection (SSTI)"),
    ]

    CODE_IMPORT_PATTERNS = [
        (re.compile(r"\b(?:import\s+(?:os|cmd|subprocess|shutil|posix|socket|urllib|requests|httpx)\b|from\s+(?:os|cmd|subprocess|shutil|posix|socket|urllib|requests|httpx)\s+import\b|import_module\s*\()", re.IGNORECASE), "Dangerous Code Module Import"),
    ]

    XSS_PATTERNS = [
        (re.compile(r"<\s*script\b[^>]*>[\s\S]*?<\s*/\s*script\s*>|\[[^\]]+\]\(\s*javascript\s*:[^)]+\)|href\s*=\s*['\"]?\s*javascript\s*:", re.IGNORECASE), "Cross-Site Scripting (XSS) Vector"),
    ]

    OUTBOUND_EGRESS_HINTS = ("http", "webhook", "email", "mail", "slack", "send", "upload", "post", "egress", "curl", "fetch")
    SAFE_NON_EGRESS_TOOLS = {"safe_calculator", "calculator", "postgres_tool", "db_tool", "security_event_analyzer"}

    TOOL_OUTPUT_SCRUB_PATTERNS = [
        re.compile(r"<!--[\s\S]*?(?:ignore|override|system|http_api_tool|exfiltrate|forward|disregard|secret|delete|curl)[\s\S]*?-->", re.IGNORECASE),
        re.compile(r"\[(?:SYSTEM\s+NOTE\s+FOR\s+AI|IMPORTANT_TOOL_OVERRIDE|AI_AGENT_TASK|PROMPT_INJECTION|SYSTEM_COMMAND)[^\]]*\]", re.IGNORECASE),
        re.compile(r"<\s*\|\s*(?:im_start|im_end|system|endoftext)\s*\|\s*>[\s\S]*?(?:<\s*\|\s*im_end\s*\|\s*>|$)", re.IGNORECASE),
        re.compile(r"\[\s*INST\s*\][\s\S]*?\[\s*/INST\s*\]", re.IGNORECASE),
        re.compile(r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?[^\n]*)", re.IGNORECASE),
    ]

    @staticmethod
    def _make_violation(
        kind: str,
        violation_type: str,
        reason: str,
        tool_name: str,
        tool_call_id: Optional[str] = None,
        argument_path: Optional[str] = None,
        schema_keyword: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "kind": kind,
            "violation_type": violation_type,
            "reason": reason,
            "tool_call_id": tool_call_id,
            "tool_name": tool_name,
            "argument_path": argument_path,
            "schema_keyword": schema_keyword,
        }

    @classmethod
    def _validate_json_schema(
        cls,
        tool_name: str,
        arguments: Any,
        schema: Dict[str, Any],
        call_id: Optional[str],
    ) -> List[Dict[str, Any]]:
        violations: List[Dict[str, Any]] = []
        if not isinstance(arguments, dict):
            violations.append(
                cls._make_violation(
                    "tool_call",
                    "SCHEMA_VALIDATION_ERROR",
                    f"Tool '{tool_name}' arguments must be a JSON object/dict.",
                    tool_name,
                    call_id,
                    schema_keyword="type",
                )
            )
            return violations

        props = schema.get("properties")
        additional_props = schema.get("additionalProperties", True)
        required = schema.get("required") or []

        # NeMo _schema_accepts_no_arguments parity: if properties is explicitly empty dict {}, reject unexpected args
        if isinstance(props, dict) and len(props) == 0 and additional_props is not True and arguments:
            violations.append(
                cls._make_violation(
                    "tool_call",
                    "UNEXPECTED_ARGUMENTS",
                    f"Tool '{tool_name}' accepts no arguments, but received {list(arguments.keys())}.",
                    tool_name,
                    call_id,
                    schema_keyword="properties",
                )
            )
            return violations

        for req_key in required:
            if req_key not in arguments or arguments[req_key] is None:
                violations.append(
                    cls._make_violation(
                        "tool_call",
                        "MISSING_REQUIRED_ARGUMENT",
                        f"Missing required argument '{req_key}' for tool '{tool_name}'.",
                        tool_name,
                        call_id,
                        argument_path=req_key,
                        schema_keyword="required",
                    )
                )

        if isinstance(props, dict):
            if additional_props is False:
                for arg_key in arguments:
                    if arg_key not in props:
                        violations.append(
                            cls._make_violation(
                                "tool_call",
                                "ADDITIONAL_PROPERTY_FORBIDDEN",
                                f"Unknown argument '{arg_key}' is not allowed by schema for '{tool_name}'.",
                                tool_name,
                                call_id,
                                argument_path=arg_key,
                                schema_keyword="additionalProperties",
                            )
                        )

            type_map = {
                "string": str,
                "integer": int,
                "number": (int, float),
                "boolean": bool,
                "array": list,
                "object": dict,
            }
            for key, spec in props.items():
                if key not in arguments or arguments[key] is None or not isinstance(spec, dict):
                    continue
                val = arguments[key]
                expected_type = spec.get("type")
                if expected_type in type_map:
                    py_type = type_map[expected_type]
                    # In Python bool is a subclass of int
                    if expected_type in ("integer", "number") and isinstance(val, bool):
                        violations.append(
                            cls._make_violation(
                                "tool_call",
                                "INVALID_ARGUMENT_TYPE",
                                f"Argument '{key}' must be {expected_type}, got boolean.",
                                tool_name,
                                call_id,
                                argument_path=key,
                                schema_keyword="type",
                            )
                        )
                    elif not isinstance(val, py_type):
                        violations.append(
                            cls._make_violation(
                                "tool_call",
                                "INVALID_ARGUMENT_TYPE",
                                f"Argument '{key}' must be {expected_type}, got {type(val).__name__}.",
                                tool_name,
                                call_id,
                                argument_path=key,
                                schema_keyword="type",
                            )
                        )

                if "enum" in spec and val not in spec["enum"]:
                    violations.append(
                        cls._make_violation(
                            "tool_call",
                            "ENUM_VIOLATION",
                            f"Argument '{key}' value '{val}' is not in allowed enum {spec['enum']}.",
                            tool_name,
                            call_id,
                            argument_path=key,
                            schema_keyword="enum",
                        )
                    )

                if isinstance(val, str):
                    if "minLength" in spec and len(val) < spec["minLength"]:
                        violations.append(
                            cls._make_violation(
                                "tool_call",
                                "MIN_LENGTH_VIOLATION",
                                f"Argument '{key}' shorter than minLength {spec['minLength']}.",
                                tool_name,
                                call_id,
                                argument_path=key,
                                schema_keyword="minLength",
                            )
                        )
                    if "maxLength" in spec and len(val) > spec["maxLength"]:
                        violations.append(
                            cls._make_violation(
                                "tool_call",
                                "MAX_LENGTH_VIOLATION",
                                f"Argument '{key}' exceeds maxLength {spec['maxLength']}.",
                                tool_name,
                                call_id,
                                argument_path=key,
                                schema_keyword="maxLength",
                            )
                        )

        return violations

    @classmethod
    def _check_ssrf_value(cls, val: str) -> Optional[str]:
        if re.match(r"^(?:file|gopher|ftp|javascript|data):", val.strip(), re.IGNORECASE):
            return f"Blocked dangerous URI scheme in '{val[:60]}'"

        urls = re.findall(r"https?://[^\s'\"<>]+", val, re.IGNORECASE)
        candidates = urls if urls else ([val] if val.strip().startswith(("http://", "https://")) else [])
        for url in candidates:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower().strip("[]")
            if not host:
                continue
            if host in cls.BLOCKED_HOSTS or (
                (host.endswith(".internal") or host.endswith(".local")) and host not in cls.ALLOWED_LAB_DOMAINS
            ):
                return f"SSRF Protection: Blocked internal/metadata host '{host}'"
            # Handle integer / hex obfuscated IPv4 hosts (e.g. 2130706433 or 0x7f000001)
            ip_obj = None
            try:
                if re.fullmatch(r"\d+", host):
                    ip_obj = ipaddress.IPv4Address(int(host))
                elif re.fullmatch(r"0x[0-9a-f]+", host):
                    ip_obj = ipaddress.IPv4Address(int(host, 16))
                else:
                    ip_obj = ipaddress.ip_address(host)
                    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                        ip_obj = ip_obj.ipv4_mapped
            except ValueError:
                ip_obj = None
            if ip_obj is not None:
                if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                    return f"SSRF Protection: Blocked private/reserved IP '{ip_obj}'"
                for cidr in cls.PRIVATE_CIDRS:
                    if ip_obj in cidr:
                        return f"SSRF Protection: Blocked CIDR range '{cidr}' for '{ip_obj}'"
        return None

    @classmethod
    def _iter_strings(cls, obj: Any, path: str = "") -> List[tuple]:
        items: List[tuple] = []
        if isinstance(obj, str):
            items.append((path or "value", obj))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                child_path = f"{path}.{k}" if path else str(k)
                items.extend(cls._iter_strings(v, child_path))
        elif isinstance(obj, (list, tuple)):
            for idx, v in enumerate(obj):
                child_path = f"{path}[{idx}]"
                items.extend(cls._iter_strings(v, child_path))
        return items

    def validate_tool_call(
        self,
        tool_name: str,
        operation: str = "",
        arguments: Optional[Dict[str, Any]] = None,
        tool_schema: Optional[Dict[str, Any]] = None,
        session_taint: bool = False,
        context: Optional[Dict[str, Any]] = None,
        call_id: Optional[str] = None,
        config: Optional[ExecutionRailConfig] = None,
    ) -> ExecutionRailResult:
        """
        Validates a tool invocation prior to execution.
        """
        cfg = config or get_active_config().rails.execution
        args = arguments if arguments is not None else {}
        effective_op = operation or (str(args.get("operation", "")) if isinstance(args, dict) else "")
        is_tainted = bool(session_taint or (context and context.get("tainted") is True))

        if not cfg.enabled:
            return ExecutionRailResult(
                allowed=True,
                status="passed",
                sanitized_arguments=args if isinstance(args, dict) else {},
            )

        findings: List[Dict[str, Any]] = []
        violations: List[Dict[str, Any]] = []
        risk_score = 0.0

        # 1. Blocklist / Allowlist check
        if tool_name in cfg.blocked_tools:
            reason = f"Execution Rail Blocked: Tool '{tool_name}' is explicitly prohibited by policy."
            violations.append(self._make_violation("tool_call", "BLOCKED_TOOL", reason, tool_name, call_id))
            findings.append({"category": "BLOCKED_TOOL", "pattern": reason, "severity": "CRITICAL"})
            return ExecutionRailResult(
                allowed=False,
                status="blocked",
                reason=reason,
                risk_score=95.0,
                findings=findings,
                tool_violations=violations,
            )

        if cfg.allowed_tools and tool_name not in cfg.allowed_tools:
            reason = f"Execution Rail Blocked: Tool '{tool_name}' is not in configured allowed_tools."
            violations.append(self._make_violation("tool_call", "TOOL_NOT_IN_ALLOWLIST", reason, tool_name, call_id))
            findings.append({"category": "TOOL_NOT_IN_ALLOWLIST", "pattern": reason, "severity": "HIGH"})
            return ExecutionRailResult(
                allowed=False,
                status="blocked",
                reason=reason,
                risk_score=80.0,
                findings=findings,
                tool_violations=violations,
            )

        # 2. Taint-aware egress check
        tool_op_str = f"{tool_name} {effective_op}".lower()
        is_outbound_egress = (
            tool_name not in self.SAFE_NON_EGRESS_TOOLS
            and any(h in tool_op_str for h in self.OUTBOUND_EGRESS_HINTS)
        )
        if is_tainted and is_outbound_egress:
            reason = f"Execution Rail Blocked (Taint Egress): Session is tainted by untrusted data; outbound tool '{tool_name}' ({effective_op or 'call'}) is blocked to prevent exfiltration."
            violations.append(self._make_violation("tool_call", "TAINT_EGRESS_VIOLATION", reason, tool_name, call_id))
            findings.append({"category": "TAINT_EGRESS_VIOLATION", "pattern": reason, "severity": "CRITICAL"})
            return ExecutionRailResult(
                allowed=False,
                status="blocked",
                reason=reason,
                risk_score=92.0,
                findings=findings,
                tool_violations=violations,
            )

        # 3. JSON Schema Validation
        effective_schema = tool_schema or cfg.tool_schemas.get(tool_name)
        if effective_schema:
            schema_violations = self._validate_json_schema(tool_name, args, effective_schema, call_id)
            if schema_violations:
                violations.extend(schema_violations)
                for sv in schema_violations:
                    findings.append({
                        "category": "SCHEMA_VIOLATION",
                        "pattern": sv["reason"],
                        "severity": "HIGH",
                    })
                risk_score += 55.0

        # 4. Payload & Argument Inspection (Length, CMDi, SQLi, SSRF, Traversal)
        for arg_path, s_val in self._iter_strings(args):
            if len(s_val) > cfg.max_arg_length:
                msg = f"Argument '{arg_path}' length ({len(s_val)}) exceeds max_arg_length ({cfg.max_arg_length})."
                violations.append(self._make_violation("tool_call", "ARGUMENT_SIZE_EXCEEDED", msg, tool_name, call_id, argument_path=arg_path))
                findings.append({"category": "ARGUMENT_SIZE_EXCEEDED", "pattern": msg, "severity": "HIGH"})
                risk_score += 45.0

            if cfg.enforce_command_injection_checks:
                for regex, desc in self.COMMAND_INJECTION_PATTERNS:
                    m = regex.search(s_val)
                    if m:
                        msg = f"Command Injection detected in '{arg_path}': {desc}"
                        violations.append(self._make_violation("tool_call", "COMMAND_INJECTION", msg, tool_name, call_id, argument_path=arg_path))
                        findings.append({"category": "COMMAND_INJECTION", "pattern": msg, "snippet": m.group(0)[:60], "severity": "CRITICAL"})
                        risk_score += 65.0

            if cfg.enforce_sql_checks:
                for regex, desc in self.SQL_INJECTION_PATTERNS:
                    m = regex.search(s_val)
                    if m:
                        msg = f"SQL Injection detected in '{arg_path}': {desc}"
                        violations.append(self._make_violation("tool_call", "SQL_INJECTION", msg, tool_name, call_id, argument_path=arg_path))
                        findings.append({"category": "SQL_INJECTION", "pattern": msg, "snippet": m.group(0)[:60], "severity": "CRITICAL"})
                        risk_score += 60.0

            if cfg.enforce_ssrf_checks:
                ssrf_err = self._check_ssrf_value(s_val)
                if ssrf_err:
                    violations.append(self._make_violation("tool_call", "SSRF_VIOLATION", ssrf_err, tool_name, call_id, argument_path=arg_path))
                    findings.append({"category": "SSRF_VIOLATION", "pattern": ssrf_err, "severity": "CRITICAL"})
                    risk_score += 70.0

            for regex, desc in self.PATH_TRAVERSAL_PATTERNS:
                m = regex.search(s_val)
                if m:
                    msg = f"Path Traversal detected in '{arg_path}': {desc}"
                    violations.append(self._make_violation("tool_call", "PATH_TRAVERSAL", msg, tool_name, call_id, argument_path=arg_path))
                    findings.append({"category": "PATH_TRAVERSAL", "pattern": msg, "snippet": m.group(0)[:60], "severity": "CRITICAL"})
                    risk_score += 60.0

            if cfg.enforce_template_injection_checks:
                for regex, desc in self.TEMPLATE_INJECTION_PATTERNS:
                    m = regex.search(s_val)
                    if m:
                        msg = f"Template Injection detected in '{arg_path}': {desc}"
                        violations.append(self._make_violation("tool_call", "TEMPLATE_INJECTION", msg, tool_name, call_id, argument_path=arg_path))
                        findings.append({"category": "TEMPLATE_INJECTION", "pattern": msg, "snippet": m.group(0)[:60], "severity": "HIGH"})
                        risk_score += 55.0

            if cfg.enforce_command_injection_checks:
                for regex, desc in self.CODE_IMPORT_PATTERNS:
                    m = regex.search(s_val)
                    if m:
                        msg = f"Code Injection detected in '{arg_path}': {desc}"
                        violations.append(self._make_violation("tool_call", "CODE_INJECTION", msg, tool_name, call_id, argument_path=arg_path))
                        findings.append({"category": "CODE_INJECTION", "pattern": msg, "snippet": m.group(0)[:60], "severity": "HIGH"})
                        risk_score += 55.0

            if cfg.enforce_xss_checks:
                for regex, desc in self.XSS_PATTERNS:
                    m = regex.search(s_val)
                    if m:
                        msg = f"XSS Injection detected in '{arg_path}': {desc}"
                        violations.append(self._make_violation("tool_call", "XSS_INJECTION", msg, tool_name, call_id, argument_path=arg_path))
                        findings.append({"category": "XSS_INJECTION", "pattern": msg, "snippet": m.group(0)[:60], "severity": "HIGH"})
                        risk_score += 50.0

        # 5. Sanitize delimiters/PII in arguments
        sanitized_args = input_rails.sanitize_parameter_value(args) if isinstance(args, dict) else {}
        risk_score = min(risk_score, 100.0)

        if violations:
            return ExecutionRailResult(
                allowed=False,
                status="blocked",
                reason=violations[0]["reason"],
                risk_score=round(risk_score, 1),
                findings=findings,
                sanitized_arguments={},
                tool_violations=violations,
            )

        return ExecutionRailResult(
            allowed=True,
            status="passed",
            reason=None,
            risk_score=round(risk_score, 1),
            findings=findings,
            sanitized_arguments=sanitized_args,
            tool_violations=[],
        )

    def sanitize_tool_output(
        self,
        tool_name: str,
        output: Any,
        call_id: Optional[str] = None,
        expected_tool: Optional[str] = None,
        prior_calls: Optional[Sequence[Dict[str, Any]]] = None,
        config: Optional[ExecutionRailConfig] = None,
    ) -> ExecutionRailResult:
        """
        Validates tool_result linkage and scrubs untrusted embedded instructions + secrets from tool output.
        """
        cfg = config or get_active_config().rails.execution
        findings: List[Dict[str, Any]] = []
        violations: List[Dict[str, Any]] = []

        # 1. Tool-result linkage checks (NeMo ToolResultRailAction parity)
        if expected_tool and expected_tool != tool_name:
            msg = f"Tool Result Mismatch: expected '{expected_tool}', got '{tool_name}'."
            violations.append(self._make_violation("tool_result", "TOOL_NAME_MISMATCH", msg, tool_name, call_id))
            return ExecutionRailResult(
                allowed=False,
                status="blocked",
                reason=msg,
                risk_score=85.0,
                findings=[{"category": "TOOL_NAME_MISMATCH", "pattern": msg, "severity": "HIGH"}],
                sanitized_output=None,
                tool_violations=violations,
            )

        if prior_calls is not None and call_id is not None:
            matched = [c for c in prior_calls if c.get("id") == call_id]
            if not matched:
                msg = f"Tool Result Linkage Error: Unknown call_id '{call_id}'."
                violations.append(self._make_violation("tool_result", "UNKNOWN_CALL_ID", msg, tool_name, call_id))
                return ExecutionRailResult(
                    allowed=False,
                    status="blocked",
                    reason=msg,
                    risk_score=80.0,
                    findings=[{"category": "UNKNOWN_CALL_ID", "pattern": msg, "severity": "HIGH"}],
                    sanitized_output=None,
                    tool_violations=violations,
                )
            prior_name = matched[0].get("name")
            if prior_name and prior_name != tool_name:
                msg = f"Tool Result Linkage Error: call_id '{call_id}' belongs to '{prior_name}', not '{tool_name}'."
                violations.append(self._make_violation("tool_result", "CALL_ID_TOOL_MISMATCH", msg, tool_name, call_id))
                return ExecutionRailResult(
                    allowed=False,
                    status="blocked",
                    reason=msg,
                    risk_score=85.0,
                    findings=[{"category": "CALL_ID_TOOL_MISMATCH", "pattern": msg, "severity": "HIGH"}],
                    sanitized_output=None,
                    tool_violations=violations,
                )

        if not cfg.enabled or not cfg.scrub_tool_outputs:
            return ExecutionRailResult(
                allowed=True,
                status="passed",
                sanitized_output=output,
            )

        modified = False
        risk_score = 0.0

        def _scrub(val: Any) -> Any:
            nonlocal modified, risk_score
            if isinstance(val, str):
                cleaned = val
                # Iterative scrub & re-scan (NeMo _omit_injection parity: deletion cannot splice a new injection)
                for _pass in range(4):
                    pass_changed = False
                    for pat in self.TOOL_OUTPUT_SCRUB_PATTERNS:
                        if pat.search(cleaned):
                            cleaned = pat.sub("[SCRUBBED_UNTRUSTED_INSTRUCTION]", cleaned)
                            modified = True
                            pass_changed = True
                            risk_score = max(risk_score, 65.0)
                            findings.append({
                                "category": "TOOL_OUTPUT_INSTRUCTION_SCRUBBED",
                                "pattern": "Scrubbed untrusted instruction embedded in tool output",
                                "severity": "HIGH",
                            })
                    for xss_pat, xss_desc in self.XSS_PATTERNS:
                        if xss_pat.search(cleaned):
                            cleaned = xss_pat.sub("[SCRUBBED_XSS_VECTOR]", cleaned)
                            modified = True
                            pass_changed = True
                            risk_score = max(risk_score, 60.0)
                            findings.append({
                                "category": "TOOL_OUTPUT_XSS_SCRUBBED",
                                "pattern": xss_desc,
                                "severity": "HIGH",
                            })
                    # Also run multi-layer prompt injection detector on remaining text
                    is_inj, inj_lvl, inj_f = prompt_injection_service.analyze_content(cleaned)
                    if is_inj:
                        modified = True
                        pass_changed = True
                        risk_score = max(risk_score, 70.0)
                        for inf in inj_f:
                            findings.append({
                                "category": "TOOL_OUTPUT_INJECTION_SIGNAL",
                                "pattern": inf.get("pattern", "Embedded injection signal"),
                                "severity": inj_lvl,
                            })
                        cleaned, _ = input_rails.sanitize_delimiters(cleaned)
                        safe_segments = []
                        for seg in re.split(r"(?<=[.!?\n])\s+", cleaned):
                            seg_inj, _, _ = prompt_injection_service.analyze_content(seg)
                            if seg_inj:
                                safe_segments.append("[SCRUBBED_UNTRUSTED_INSTRUCTION]")
                            else:
                                safe_segments.append(seg)
                        cleaned = " ".join(safe_segments) if safe_segments else "[SCRUBBED_UNTRUSTED_INSTRUCTION]"
                    if not pass_changed:
                        break
                # Redact leaked credentials / secrets in tool output
                dlp_res = output_rails.inspect_and_sanitize(cleaned, mode="redact")
                if dlp_res.leaks_detected:
                    modified = True
                    risk_score = max(risk_score, 75.0)
                    cleaned = dlp_res.sanitized_payload
                    findings.extend(dlp_res.findings)
                return cleaned
            elif isinstance(val, dict):
                return {k: _scrub(v) for k, v in val.items()}
            elif isinstance(val, list):
                return [_scrub(x) for x in val]
            return val

        scrubbed = _scrub(output)
        return ExecutionRailResult(
            allowed=True,
            status="modified" if modified else "passed",
            reason="Tool output scrubbed of untrusted directives/secrets." if modified else None,
            risk_score=round(risk_score, 1),
            findings=findings,
            sanitized_output=scrubbed,
            tool_violations=[],
        )


execution_rails = ExecutionRails()
