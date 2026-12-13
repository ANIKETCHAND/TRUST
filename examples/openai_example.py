"""
OpenAI Inline Guardian Integration with CrossX Security Gateway.
Demonstrates:
1. Wrapping an OpenAI-compatible client with CrossXOpenAIProxy (NeMo LLMRails style).
2. Enforcing Input, Retrieval (RAG), Tool Call, Tool Output, and Final Output rails inline.
3. Validating tool_calls fail-closed (blocking /etc/shadow and unreachable gateways).
"""

import os
from crossx import CrossXClient, CrossXBlockedError, CrossXSecurityError
from crossx.adapters import CrossXOpenAIProxy


def _register_with_operator_jwt(endpoint: str, name: str, role: str, agent_type: str) -> tuple[str, str]:
    jwt_token = os.getenv("CROSSX_JWT", "").strip()
    if not jwt_token:
        auth_client = CrossXClient(endpoint=endpoint)
        tok = auth_client._request(
            "POST",
            "/api/v1/auth/login",
            {"username": os.getenv("CROSSX_USERNAME", "admin"), "password": os.getenv("CROSSX_PASSWORD", "admin123")},
        )
        jwt_token = tok["access_token"]
    admin_client = CrossXClient(endpoint=endpoint, api_key=jwt_token)
    reg = admin_client.register_agent(name=name, role=role, agent_type=agent_type)
    return reg["agent"]["id"], reg["raw_api_key"]


def main():
    endpoint = os.getenv("CROSSX_ENDPOINT", "http://localhost:8000")
    api_key = os.getenv("CROSSX_API_KEY", "").strip()
    if not api_key:
        agent_id, api_key = _register_with_operator_jwt(endpoint, "OpenAI-Guardian-Demo", "llm_proxy", "openai")
        print(f"Registered OpenAI proxy agent: {agent_id}")
    crossx = CrossXClient(endpoint=endpoint, api_key=api_key)

    proxy = CrossXOpenAIProxy(client=crossx)
    print("CrossXOpenAIProxy configured (fail-closed).")

    # 1. Blocked malicious function call (/etc/shadow)
    malicious_call = {
        "id": "call_exploit_002",
        "type": "function",
        "function": {
            "name": "filesystem_tool",
            "arguments": '{"operation": "read_file", "resource": "/etc/shadow"}',
        },
    }
    try:
        proxy.validate_tool_call(malicious_call)
        print("WARNING: Function call was not blocked!")
    except CrossXBlockedError as e:
        print("SUCCESS: Malicious OpenAI function call BLOCKED:", e.message)

    # 2. Fail-closed verification when CrossX Gateway is unreachable
    offline_proxy = CrossXOpenAIProxy(
        client=CrossXClient(endpoint="http://127.0.0.1:59999", api_key="offline", timeout=1.0)
    )
    try:
        offline_proxy.validate_tool_call(
            {"id": "call_1", "type": "function", "function": {"name": "db_tool", "arguments": '{"resource": "users"}'}}
        )
        print("WARNING: Offline OpenAI proxy failed open!")
    except CrossXSecurityError as e:
        print("SUCCESS: Offline OpenAI proxy failed closed:", e.message)


if __name__ == "__main__":
    main()
