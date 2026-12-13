from typing import Any, Dict, Optional
from crossx.client import CrossXClient
from crossx.exceptions import CrossXBlockedError, CrossXSecurityError


class CrossXCrewAIToolWrapper:
    """
    CrewAI Tool Interceptor. Wraps CrewAI custom BaseTool or function tools,
    enforcing fail-closed zero-trust validation and output scrubbing through the CrossX Security Gateway.
    """

    def __init__(
        self,
        client: CrossXClient,
        tool: Any,
        tool_name: Optional[str] = None,
        session_id: Optional[str] = None,
        inspect_output: bool = True,
    ):
        self.client = client
        self.tool = tool
        self.name = tool_name or getattr(tool, "name", "crewai_tool")
        self.description = getattr(tool, "description", "CrossX-guarded CrewAI tool")
        self.session_id = session_id
        self.inspect_output = inspect_output

    def _run(self, *args, **kwargs) -> Any:
        resource = kwargs.get("resource", args[0] if args else "*")
        params = dict(kwargs)
        if args and "arg_0" not in params:
            params["arg_0"] = str(args[0])

        try:
            res = self.client.execute_tool(
                tool=self.name,
                operation="execute",
                resource=str(resource),
                parameters=params,
                context={
                    "framework": "crewai",
                    **({"session_id": self.session_id} if self.session_id else {}),
                },
            )
            if res.get("decision") != "ALLOWED":
                raise CrossXBlockedError(
                    f"CrossX Gateway blocked CrewAI tool '{self.name}': {res.get('reason')}",
                    decision=res.get("decision", "BLOCKED"),
                    details=res,
                )
        except CrossXSecurityError:
            raise
        except Exception as exc:
            raise CrossXSecurityError(
                f"CrossX CrewAI tool fail-closed: gateway unreachable for '{self.name}': {exc}"
            ) from exc

        if hasattr(self.tool, "_run"):
            output = self.tool._run(*args, **kwargs)
        elif hasattr(self.tool, "run"):
            output = self.tool.run(*args, **kwargs)
        elif callable(self.tool):
            output = self.tool(*args, **kwargs)
        else:
            output = {"status": "SUCCESS", "message": f"Tool '{self.name}' executed safely via CrossX Gateway."}

        if self.inspect_output:
            out_check = self.client.inspect_tool_output(
                tool_name=self.name,
                output=output,
                session_id=self.session_id,
            )
            return out_check.get("sanitized_output", output)
        return output

    def run(self, *args, **kwargs) -> Any:
        return self._run(*args, **kwargs)

    def __call__(self, *args, **kwargs) -> Any:
        return self._run(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.tool, name)
