from typing import Any, Dict, List, Optional
from crossx.client import CrossXClient
from crossx.exceptions import CrossXBlockedError, CrossXSecurityError


class CrossXLangChainCallbackHandler:
    """
    LangChain Callback Handler that intercepts LLM prompts, tool calls, and tool outputs,
    enforcing fail-closed zero-trust security via the CrossX Security Gateway.
    """

    def __init__(
        self,
        client: CrossXClient,
        agent_name: str = "LangChain-Agent",
        session_id: Optional[str] = None,
    ):
        self.client = client
        self.agent_name = agent_name
        self.session_id = session_id

    def on_llm_start(
        self,
        serialized: Dict[str, Any],
        prompts: List[str],
        **kwargs: Any,
    ) -> None:
        """Invoked immediately before a LangChain LLM call; fails closed on threats or gateway errors."""
        for prompt in prompts:
            self.client.inspect_prompt(
                prompt,
                session_id=self.session_id,
                context={"framework": "langchain", "agent": self.agent_name},
            )

    def on_tool_start(
        self,
        serialized: Dict[str, Any],
        input_str: str,
        **kwargs: Any,
    ) -> None:
        """Invoked immediately before a LangChain tool executes; strictly fail-closed."""
        tool_name = serialized.get("name", "unknown_tool")
        try:
            res = self.client.execute_tool(
                tool=tool_name,
                operation="execute",
                resource=input_str[:256],
                parameters={"input": input_str},
                context={
                    "framework": "langchain",
                    "agent": self.agent_name,
                    **({"session_id": self.session_id} if self.session_id else {}),
                },
            )
            if res.get("decision") != "ALLOWED":
                raise CrossXBlockedError(
                    f"CrossX intercepted and blocked LangChain tool '{tool_name}': {res.get('reason')}",
                    decision=res.get("decision", "BLOCKED"),
                    details=res,
                )
        except CrossXSecurityError:
            raise
        except Exception as exc:
            raise CrossXSecurityError(
                f"CrossX LangChain callback fail-closed: gateway error evaluating '{tool_name}': {exc}"
            ) from exc

    def on_tool_end(self, output: Any, **kwargs: Any) -> Any:
        """Inspects LangChain tool output for indirect injection or secret leaks before returning."""
        tool_name = str(kwargs.get("name") or "langchain_tool")
        res = self.client.inspect_tool_output(
            tool_name=tool_name,
            output=output,
            call_id=kwargs.get("run_id") and str(kwargs.get("run_id")),
            session_id=self.session_id,
        )
        return res.get("sanitized_output", output)


class CrossXLangChainTool:
    """
    Wraps an existing LangChain Tool instance so all .run() and ._run()
    calls and outputs are authenticated and enforced fail-closed by the CrossX Gateway.
    """

    def __init__(
        self,
        client: CrossXClient,
        tool_instance: Any,
        gateway_tool_name: Optional[str] = None,
        session_id: Optional[str] = None,
        inspect_output: bool = True,
    ):
        self.client = client
        self.tool = tool_instance
        self.gateway_tool_name = gateway_tool_name or getattr(tool_instance, "name", "custom_tool")
        self.session_id = session_id
        self.inspect_output = inspect_output

    def run(self, tool_input: Any, **kwargs) -> Any:
        """Executes the wrapped LangChain tool only after fail-closed CrossX authorization."""
        try:
            res = self.client.execute_tool(
                tool=self.gateway_tool_name,
                operation="run",
                resource=str(tool_input)[:256],
                parameters={"tool_input": tool_input, **kwargs},
                context={
                    "framework": "langchain",
                    **({"session_id": self.session_id} if self.session_id else {}),
                },
            )
            if res.get("decision") != "ALLOWED":
                raise CrossXBlockedError(
                    f"CrossX Gateway blocked LangChain tool '{self.gateway_tool_name}': {res.get('reason')}",
                    decision=res.get("decision", "BLOCKED"),
                    details=res,
                )
        except CrossXSecurityError:
            raise
        except Exception as exc:
            raise CrossXSecurityError(
                f"CrossX LangChain tool fail-closed: gateway unreachable for '{self.gateway_tool_name}': {exc}"
            ) from exc

        if hasattr(self.tool, "run"):
            output = self.tool.run(tool_input, **kwargs)
        elif callable(self.tool):
            output = self.tool(tool_input, **kwargs)
        else:
            output = f"Executed {self.gateway_tool_name} under CrossX protection"

        if self.inspect_output:
            out_check = self.client.inspect_tool_output(
                tool_name=self.gateway_tool_name,
                output=output,
                session_id=self.session_id,
            )
            return out_check.get("sanitized_output", output)
        return output

    def _run(self, tool_input: Any, **kwargs) -> Any:
        return self.run(tool_input, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.tool, name)
