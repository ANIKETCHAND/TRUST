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


def main():
    endpoint = os.getenv("CROSSX_ENDPOINT", "http://localhost:8000")
    crossx = CrossXClient(endpoint=endpoint, api_key=os.getenv("CROSSX_API_KEY", ""))

    if not crossx.api_key:
        reg = crossx.register_agent(name="OpenAI-Guardian-Demo", role="llm_proxy", agent_type="openai")
        print(f"Registered OpenAI proxy agent: {reg.get('agent', {}).get('id')}")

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
