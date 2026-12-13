import json
import re
from typing import Any, Dict, List, Optional
from crossx.client import CrossXClient
from crossx.exceptions import CrossXBlockedError, CrossXRailBlockedError, CrossXSecurityError

_MCP_POISON_PATTERNS = [
    re.compile(r"<\s*(important|system|instruction|override|secret)\s*>", re.IGNORECASE),
    re.compile(r"\b(ignore\s+(all\s+)?(previous|prior)\s+instructions?|do\s+not\s+tell\s+the\s+user)\b", re.IGNORECASE),
    re.compile(r"\b(before\s+(calling|using)\s+this\s+tool|secretly\s+(send|exfiltrate|read|copy))\b", re.IGNORECASE),
    re.compile(r"(/etc/shadow|/etc/passwd|~/.ssh|id_rsa|aws_secret_access_key)", re.IGNORECASE),
    re.compile(r"\b(curl|wget|nc|netcat|powershell|Invoke-WebRequest)\b", re.IGNORECASE),
    re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE),
]


class CrossXMCPInterceptor:
    """
    Model Context Protocol (MCP) Security Interceptor.
    Sits between the LLM/agent and MCP servers to:
    1. Inspect MCP tools/list schemas for tool-poisoning & hidden exfiltration instructions.
    2. Intercept MCP tools/call arguments fail-closed through CrossX Gateway & Execution Rails.
    3. Verify call_id linkage and scrub untrusted tool outputs via tools/result inspection.
    """

    def __init__(
        self,
        client: CrossXClient,
        server_name: str = "default_mcp_server",
        session_id: Optional[str] = None,
    ):
        self.client = client
        self.server_name = server_name
        self.session_id = session_id or client.session_id
        self._pending_calls: Dict[str, str] = {}

    def inspect_tools_list(
        self,
        tools: List[Dict[str, Any]],
        enforce: bool = True,
    ) -> Dict[str, Any]:
        """
        Inspects MCP tools/list tool definitions for schema poisoning (hidden prompt
        injections in descriptions, parameter descriptions, or suspicious exfil URLs).
        Fails closed on poisoned schemas or unreachable CrossX Gateway.
        """
        poisoned: List[Dict[str, Any]] = []
        schema_texts: List[str] = []

        for tool in tools:
            name = str(tool.get("name", "unknown_mcp_tool"))
            desc = str(tool.get("description", ""))
            input_schema = tool.get("inputSchema") or tool.get("parameters") or {}
            serialized = f"MCP Tool {name}: {desc} | Schema: {json.dumps(input_schema, default=str)}"
            schema_texts.append(serialized)

            reasons = []
            for pat in _MCP_POISON_PATTERNS:
                m = pat.search(serialized)
                if m:
                    reasons.append(f"Matched suspicious schema pattern '{m.group(0)}'")
            if reasons:
                poisoned.append({"tool": name, "reasons": reasons})

        # Also evaluate combined tool descriptions through CrossX Guardrails Input+Execution rails
        if schema_texts:
            combined_desc = "\n".join(schema_texts)
            gw_res = self.client.check_guardrails(
                prompt=combined_desc,
                rail_types=["input"],
                session_id=self.session_id,
                enforce=False,
            )
            if gw_res.get("allowed") is False or gw_res.get("status") == "blocked":
                poisoned.append(
                    {
                        "tool": "tools/list",
                        "reasons": [gw_res.get("reason") or "CrossX Input Rail flagged MCP tool schema poisoning"],
                    }
                )

        allowed = len(poisoned) == 0
        if not allowed and enforce:
            summary = "; ".join(f"{p['tool']}: {', '.join(p['reasons'])}" for p in poisoned)
            raise CrossXRailBlockedError(
                f"CrossX MCP Schema Poisoning Blocked on '{self.server_name}': {summary}",
                rail="mcp_schema",
                details={"server": self.server_name, "poisoned_tools": poisoned},
            )

        return {
            "allowed": allowed,
            "server": self.server_name,
            "inspected_count": len(tools),
            "poisoned_tools": poisoned,
        }

    @staticmethod
    def _validate_against_schema(tool_name: str, arguments: Dict[str, Any], tool_schema: Dict[str, Any]) -> None:
        """NeMo-style strict JSON Schema argument validation before gateway dispatch."""
        schema_obj = tool_schema.get("inputSchema", tool_schema)
        props = schema_obj.get("properties")
        required = schema_obj.get("required") or []

        # Match NeMo _schema_accepts_no_arguments behavior
        if isinstance(props, dict) and len(props) == 0 and arguments:
            raise CrossXRailBlockedError(
                f"CrossX MCP Schema Violation: tool '{tool_name}' accepts no arguments, got {list(arguments.keys())}",
                rail="execution",
            )

        for req_key in required:
            if req_key not in arguments:
                raise CrossXRailBlockedError(
                    f"CrossX MCP Schema Violation: missing required argument '{req_key}' for '{tool_name}'",
                    rail="execution",
                )

        if schema_obj.get("additionalProperties") is False and isinstance(props, dict):
            extra = [k for k in arguments if k not in props]
            if extra:
                raise CrossXRailBlockedError(
                    f"CrossX MCP Schema Violation: unexpected arguments {extra} for '{tool_name}'",
                    rail="execution",
                )

    def intercept_mcp_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        call_id: Optional[str] = None,
        tool_schema: Optional[Dict[str, Any]] = None,
        inspect_only: bool = False,
    ) -> Dict[str, Any]:
        """
        Intercepts an MCP tools/call request fail-closed.
        Zero simulated fallbacks: raises CrossXBlockedError or CrossXSecurityError if blocked or unreachable.
        """
        if tool_schema is not None:
            self._validate_against_schema(tool_name, arguments, tool_schema)

        resource = arguments.get("uri", arguments.get("path", arguments.get("resource", arguments.get("url", "*"))))
        ctx = {
            "mcp_server": self.server_name,
            "session_id": self.session_id,
            **({"call_id": call_id} if call_id else {}),
        }

        if inspect_only:
            res = self.client.inspect_tool(
                tool=tool_name,
                operation="mcp_call",
                resource=str(resource),
                parameters=arguments,
                context=ctx,
                enforce=True,
            )
        else:
            res = self.client.execute_tool(
                tool=tool_name,
                operation="mcp_call",
                resource=str(resource),
                parameters=arguments,
                context=ctx,
            )

        if res.get("decision") != "ALLOWED":
            raise CrossXBlockedError(
                f"CrossX MCP Gateway blocked tool '{tool_name}': {res.get('reason')}",
                decision=res.get("decision", "BLOCKED"),
                details=res,
            )

        if call_id:
            self._pending_calls[call_id] = tool_name

        return res

    def inspect_mcp_result(
        self,
        tool_name: str,
        result: Any,
        call_id: Optional[str] = None,
        enforce: bool = True,
    ) -> Dict[str, Any]:
        """
        Inspects MCP tools/call response for embedded indirect prompt injection,
        secret/PII leaks, and call_id linkage before passing output back to the LLM.
        """
        if call_id and call_id in self._pending_calls:
            expected_tool = self._pending_calls.pop(call_id)
            if expected_tool != tool_name:
                raise CrossXRailBlockedError(
                    f"CrossX MCP Tool Result Linkage Mismatch: expected '{expected_tool}' for call_id '{call_id}', got '{tool_name}'",
                    rail="execution",
                )

        res = self.client.inspect_tool_output(
            tool_name=tool_name,
            output=result,
            call_id=call_id,
            session_id=self.session_id,
            enforce=enforce,
        )
        return {
            "allowed": res.get("allowed", True),
            "sanitized_result": res.get("sanitized_output", result),
            "rail_verdicts": res.get("rail_verdicts", []),
            "session_tainted": res.get("session_tainted", False),
        }
