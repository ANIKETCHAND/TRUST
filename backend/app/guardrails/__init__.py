"""
NVIDIA NeMo-style 5-Stage Guardrails Pipeline for CrossX:
1. Input Rails (input_rails)
2. Dialog & Topic Rails (dialog_rails)
3. Retrieval / RAG Rails (retrieval_rails)
4. Execution / Tool Call & Result Rails (execution_rails)
5. Output / DLP Rails (output_rails)
Backed by declarative YAML/JSON configuration (config_loader).
"""

from app.guardrails.colang_flows import (
    ColangFlowRule,
    ColangProgram,
    evaluate_colang_program,
    parse_colang,
)
from app.guardrails.config_loader import (
    GuardrailsConfig,
    RailsConfig,
    RailsConfigLoader,
    get_active_config,
    get_colang_program,
    get_config_yaml,
    load_colang_flows,
    load_guardrails_config,
    rails_config_loader,
    update_active_config,
)
from app.guardrails.content_safety import (
    FactCheckResult,
    check_grounding_async,
    check_grounding_deterministic,
    classify_content_safety,
    detect_script_anomalies,
)
from app.guardrails.context_bloat import ContextBloatResult, evaluate_context_bloat
from app.guardrails.dialog_rails import DialogRailResult, DialogRails, dialog_rails
from app.guardrails.execution_rails import ExecutionRailResult, ExecutionRails, execution_rails
from app.guardrails.input_rails import InputRailResult, InputRails, input_rails
from app.guardrails.output_rails import OutputRailResult, OutputRails, output_rails
from app.guardrails.retrieval_rails import RetrievalRailResult, RetrievalRails, retrieval_rails

__all__ = [
    "GuardrailsConfig",
    "RailsConfig",
    "RailsConfigLoader",
    "rails_config_loader",
    "get_active_config",
    "load_guardrails_config",
    "update_active_config",
    "get_config_yaml",
    "get_colang_program",
    "load_colang_flows",
    "ColangProgram",
    "ColangFlowRule",
    "parse_colang",
    "evaluate_colang_program",
    "ContextBloatResult",
    "evaluate_context_bloat",
    "FactCheckResult",
    "check_grounding_deterministic",
    "check_grounding_async",
    "classify_content_safety",
    "detect_script_anomalies",
    "input_rails",
    "InputRails",
    "InputRailResult",
    "dialog_rails",
    "DialogRails",
    "DialogRailResult",
    "retrieval_rails",
    "RetrievalRails",
    "RetrievalRailResult",
    "execution_rails",
    "ExecutionRails",
    "ExecutionRailResult",
    "output_rails",
    "OutputRails",
    "OutputRailResult",
]
