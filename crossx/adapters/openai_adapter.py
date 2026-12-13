import json
from typing import Any, Callable, Dict, List, Optional
from crossx.client import CrossXClient
from crossx.exceptions import CrossXBlockedError, CrossXRailBlockedError, CrossXSecurityError


class _ChatCompletionsNamespace:
    """Drop-in `client.chat.completions.create(...)` interface backed by CrossXOpenAIProxy."""

    def __init__(self, proxy: "CrossXOpenAIProxy"):
        self._proxy = proxy

    def create(self, **kwargs: Any) -> Any:
        return self._proxy.chat_completions(**kwargs)


class _ChatNamespace:
    def __init__(self, proxy: "CrossXOpenAIProxy"):
        self.completions = _ChatCompletionsNamespace(proxy)


class CrossXOpenAIProxy:
    """
    OpenAI-Compatible Inline Guardian Proxy & Tool Call Interceptor (NeMo LLMRails Parity).

    Supports two seamless integration modes:
    1. Proxy Mode (openai_client=None): Routes OpenAI chat completions directly through
       CrossX's /v1/chat/completions inline 5-stage guardian proxy.
    2. Wrapper Mode (openai_client=<OpenAI>): Wraps any OpenAI-compatible client inline,
       enforcing Input, Dialog, Retrieval (RAG), Tool Call, Tool Output, and Final Output rails
       fail-closed before and after every model call.
    """

    def __init__(
        self,
        client: CrossXClient,
        openai_client: Optional[Any] = None,
        session_id: Optional[str] = None,
        output_mode: str = "block",
    ):
        self.crossx_client = client
        self.openai_client = openai_client
        self.session_id = session_id or client.session_id
        self.output_mode = output_mode
        self.chat = _ChatNamespace(self)

    def validate_tool_call(
        self,
        tool_call: Dict[str, Any],
        inspect_only: bool = False,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Validates an OpenAI tool_call dict:
        { "id": "call_123", "type": "function", "function": { "name": "...", "arguments": "{...}" } }
        Strictly fail-closed: raises CrossXBlockedError or CrossXSecurityError on denial/unreachable.
        """
        fn_data = tool_call.get("function", {})
        tool_name = fn_data.get("name") or tool_call.get("name") or "unknown_function"
        args_raw = fn_data.get("arguments", tool_call.get("arguments", "{}"))

        try:
            parsed_args = json.loads(args_raw) if isinstance(args_raw, str) else (args_raw or {})
        except Exception as exc:
            raise CrossXRailBlockedError(
                f"CrossX Execution Rail blocked malformed JSON arguments for '{tool_name}': {exc}",
                rail="execution",
            ) from exc

        if not isinstance(parsed_args, dict):
            parsed_args = {"raw": parsed_args}

        resource = parsed_args.get(
            "resource",
            parsed_args.get("file_path", parsed_args.get("path", parsed_args.get("url", parsed_args.get("query", "*")))),
        )
        operation = str(parsed_args.get("operation", "call"))
        ctx = {
            "framework": "openai_compatible",
            "session_id": session_id or self.session_id,
            **({"tool_call_id": tool_call["id"]} if tool_call.get("id") else {}),
        }

        if inspect_only:
            res = self.crossx_client.inspect_tool(
                tool=tool_name,
                operation=operation,
                resource=str(resource),
                parameters=parsed_args,
                context=ctx,
                enforce=True,
            )
        else:
            res = self.crossx_client.execute_tool(
                tool=tool_name,
                operation=operation,
                resource=str(resource),
                parameters=parsed_args,
                context=ctx,
            )

        if res.get("decision") != "ALLOWED":
            raise CrossXBlockedError(
                f"CrossX Gateway blocked OpenAI function call '{tool_name}': {res.get('reason')}",
                decision=res.get("decision", "BLOCKED"),
                details=res,
            )
        return res

    def filter_safe_tool_calls(self, tool_calls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Validates a batch of tool_calls fail-closed, raising CrossXBlockedError on any violation."""
        safe_calls = []
        for call in tool_calls:
            self.validate_tool_call(call)
            safe_calls.append(call)
        return safe_calls

    @staticmethod
    def _extract_choice_message(resp: Any) -> Dict[str, Any]:
        """Normalizes an OpenAI SDK ChatCompletion object or dict into a dict message."""
        if isinstance(resp, dict):
            choices = resp.get("choices") or []
            if not choices:
                return {"role": "assistant", "content": ""}
            msg = choices[0].get("message") or {}
            return {
                "role": msg.get("role", "assistant"),
                "content": msg.get("content"),
                "tool_calls": msg.get("tool_calls") or [],
            }

        choices = getattr(resp, "choices", None) or []
        if not choices:
            return {"role": "assistant", "content": ""}
        msg = getattr(choices[0], "message", None)
        if msg is None:
            return {"role": "assistant", "content": ""}
        raw_tcs = getattr(msg, "tool_calls", None) or []
        norm_tcs = []
        for tc in raw_tcs:
            if isinstance(tc, dict):
                norm_tcs.append(tc)
            else:
                fn = getattr(tc, "function", None)
                norm_tcs.append(
                    {
                        "id": getattr(tc, "id", None),
                        "type": getattr(tc, "type", "function"),
                        "function": {
                            "name": getattr(fn, "name", ""),
                            "arguments": getattr(fn, "arguments", "{}"),
                        },
                    }
                )
        return {
            "role": getattr(msg, "role", "assistant"),
            "content": getattr(msg, "content", None),
            "tool_calls": norm_tcs,
        }

    def chat_completions(
        self,
        messages: List[Dict[str, Any]],
        model: str = "gpt-4o-mini",
        tools: Optional[List[Dict[str, Any]]] = None,
        retrieved_chunks: Optional[List[Any]] = None,
        tool_executor: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
        session_id: Optional[str] = None,
        max_tool_rounds: int = 3,
        mode: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Executes an OpenAI-compatible chat completion guarded by CrossX's 5-stage inline pipeline.
        """
        eff_session = session_id or self.session_id
        eff_mode = mode or self.output_mode

        # Proxy Mode: delegate entire 5-stage pipeline to CrossX /v1/chat/completions
        if self.openai_client is None:
            guardrails_cfg: Dict[str, Any] = {
                "session_id": eff_session,
                "enforce": True,
                "mode": eff_mode,
            }
            if retrieved_chunks is not None:
                guardrails_cfg["retrieved_chunks"] = [
                    c if isinstance(c, dict) else {"content": str(c), "source": "rag", "trust_level": "UNTRUSTED"}
                    for c in retrieved_chunks
                ]
            return self.crossx_client.chat_completions(
                messages=messages,
                model=model,
                tools=tools,
                guardrails=guardrails_cfg,
                **kwargs,
            )

        # Wrapper Mode: enforce 5 stages inline around the wrapped OpenAI client
        # Stage 1: Input & Dialog Rails
        self.crossx_client.check_guardrails(
            messages=messages,
            rail_types=["input", "dialog"],
            session_id=eff_session,
            enforce=True,
        )

        # Stage 2: Retrieval Rails (RAG document poisoning defense + session taint)
        working_messages = list(messages)
        safe_chunks = None
        if retrieved_chunks:
            user_msgs = [m.get("content", "") for m in messages if m.get("role") == "user"]
            query = user_msgs[-1] if user_msgs else None
            ret_res = self.crossx_client.check_retrieval(
                chunks=retrieved_chunks,
                query=query,
                session_id=eff_session,
                enforce=True,
            )
            safe_chunks = ret_res.get("safe_chunks", [])
            if safe_chunks:
                context_text = "\n\n".join(
                    c.get("content", str(c)) if isinstance(c, dict) else str(c) for c in safe_chunks
                )
                working_messages.insert(
                    0,
                    {"role": "system", "content": f"Verified Retrieved Context:\n{context_text}"},
                )

        # Stage 3 & 4: Upstream LLM Generation + Inline Tool Call & Tool Result Rails
        trail: List[Dict[str, Any]] = []
        resp: Any = None
        for _ in range(max_tool_rounds + 1):
            call_kwargs: Dict[str, Any] = {"model": model, "messages": working_messages, **kwargs}
            if tools is not None:
                call_kwargs["tools"] = tools

            resp = self.openai_client.chat.completions.create(**call_kwargs)
            assistant_msg = self._extract_choice_message(resp)
            tool_calls = assistant_msg.get("tool_calls") or []

            if not tool_calls:
                # Stage 5: Final Output Rail
                content = assistant_msg.get("content") or ""
                if content:
                    out_res = self.crossx_client.inspect_output(
                        output_text=content,
                        messages=working_messages,
                        retrieved_chunks=safe_chunks,
                        session_id=eff_session,
                        enforce=(eff_mode != "redact"),
                        mode=eff_mode,
                    )
                    final_content = out_res.get("sanitized_output") or content
                else:
                    final_content = content

                if isinstance(resp, dict):
                    result = dict(resp)
                    if result.get("choices"):
                        result["choices"][0]["message"]["content"] = final_content
                    result["crossx_guardrails"] = {
                        "session_id": eff_session,
                        "status": "passed",
                        "tool_validations": trail,
                    }
                    return result

                return {
                    "id": getattr(resp, "id", "chatcmpl-crossx"),
                    "object": "chat.completion",
                    "model": getattr(resp, "model", model),
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": final_content},
                            "finish_reason": "stop",
                        }
                    ],
                    "crossx_guardrails": {
                        "session_id": eff_session,
                        "status": "passed",
                        "tool_validations": trail,
                    },
                }

            # Validate every tool call fail-closed
            for tc in tool_calls:
                val_res = self.validate_tool_call(tc, session_id=eff_session)
                trail.append({"tool_call_id": tc.get("id"), "decision": val_res.get("decision")})

            if tool_executor is None:
                # Caller handles executing the validated tool calls
                if isinstance(resp, dict):
                    return {**resp, "crossx_guardrails": {"session_id": eff_session, "tool_validations": trail}}
                return {
                    "id": getattr(resp, "id", "chatcmpl-crossx"),
                    "object": "chat.completion",
                    "model": getattr(resp, "model", model),
                    "choices": [{"index": 0, "message": assistant_msg, "finish_reason": "tool_calls"}],
                    "crossx_guardrails": {"session_id": eff_session, "tool_validations": trail},
                }

            # Append assistant tool-call turn, execute tools, and scrub outputs via Tool Result Rail
            working_messages.append(
                {
                    "role": "assistant",
                    "content": assistant_msg.get("content") or "",
                    "tool_calls": tool_calls,
                }
            )
            for tc in tool_calls:
                fn = tc.get("function", {})
                tc_name = fn.get("name", "unknown")
                tc_args = json.loads(fn.get("arguments", "{}")) if isinstance(fn.get("arguments"), str) else (fn.get("arguments") or {})
                raw_tool_out = tool_executor(tc_name, tc_args)
                out_res = self.crossx_client.inspect_tool_output(
                    tool_name=tc_name,
                    output=raw_tool_out,
                    call_id=tc.get("id"),
                    session_id=eff_session,
                    enforce=True,
                )
                safe_tool_out = out_res.get("sanitized_output", raw_tool_out)
                working_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.get("id") or tc_name,
                        "name": tc_name,
                        "content": safe_tool_out if isinstance(safe_tool_out, str) else json.dumps(safe_tool_out, default=str),
                    }
                )

        raise CrossXSecurityError("CrossX OpenAI Proxy exceeded maximum tool execution rounds.")
