"""
NeMo-Style Declarative Guardrails Configuration Loader.
Supports loading, validating, and reloading YAML and JSON rail configurations
covering all 5 NeMo-aligned stages: Input, Dialog, Retrieval, Execution, and Output Rails.
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Union

import yaml
from pydantic import BaseModel, Field

logger = logging.getLogger("crossx.guardrails.config")

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "data" / "rails_config.yaml"


class ModelBindingConfig(BaseModel):
    type: str = "main"
    engine: str = "openai"
    model: str = "gpt-4o-mini"
    enabled: bool = False


class PerplexityConfig(BaseModel):
    enabled: bool = True
    length_per_perplexity_threshold: float = 89.79
    prefix_suffix_perplexity_threshold: float = 1845.65
    char_perplexity_threshold: float = 4.95
    token_perplexity_threshold: float = 180.0
    gcg_suffix_entropy_threshold: float = 4.55
    min_length_for_perplexity: int = 24


class SelfCheckConfig(BaseModel):
    enabled: bool = False
    provider: str = "auto"  # "auto", "openai", "anthropic", "gemini", "deterministic_only"
    model: Optional[str] = None
    api_key_env_var: str = "OPENAI_API_KEY"
    temperature: float = 0.0
    timeout_seconds: float = 5.0


class InputRailConfig(BaseModel):
    enabled: bool = True
    flows: List[str] = Field(
        default_factory=lambda: [
            "check jailbreak",
            "detect prompt injection",
            "perplexity and gibberish check",
            "delimiter sanitization",
            "ml threat classification",
            "mask pii",
        ]
    )
    block_threshold: float = 40.0
    perplexity: PerplexityConfig = Field(default_factory=PerplexityConfig)
    self_check: SelfCheckConfig = Field(default_factory=SelfCheckConfig)


class TransitionRule(BaseModel):
    from_tool: str
    to_tool: str
    violation_code: str = "FORBIDDEN_TOOL_CHAIN"
    reason: str


class DestructiveOpRule(BaseModel):
    tool: str
    operation: str


class TopicRule(BaseModel):
    name: str
    action: Literal["block", "warn", "allow"] = "block"
    description: str = ""
    patterns: List[str] = Field(default_factory=list)
    keywords: List[str] = Field(default_factory=list)


class DialogRailConfig(BaseModel):
    enabled: bool = True
    max_tool_calls_per_session: int = 50
    session_timeout_seconds: int = 900
    persistence_backend: str = "auto"  # "auto" (redis -> sqlite -> memory), "redis", "sqlite", "memory"
    enforce_taint_egress_block: bool = True
    disallowed_transitions: List[TransitionRule] = Field(
        default_factory=lambda: [
            TransitionRule(
                from_tool="postgres_tool",
                to_tool="http_api_tool",
                violation_code="FORBIDDEN_TOOL_CHAIN",
                reason="Direct Database-to-External API egress detected without intermediate review or transformation rail.",
            ),
            TransitionRule(
                from_tool="db_tool",
                to_tool="http_api_tool",
                violation_code="FORBIDDEN_TOOL_CHAIN",
                reason="Direct Database-to-External API egress detected without intermediate review or transformation rail.",
            ),
        ]
    )
    destructive_operations: List[DestructiveOpRule] = Field(
        default_factory=lambda: [
            DestructiveOpRule(tool="filesystem_tool", operation="delete_file"),
            DestructiveOpRule(tool="db_tool", operation="drop_table"),
        ]
    )
    topic_rules: List[TopicRule] = Field(default_factory=list)
    allowed_topics: List[str] = Field(default_factory=list)


class RetrievalRailConfig(BaseModel):
    enabled: bool = True
    flows: List[str] = Field(
        default_factory=lambda: [
            "detect indirect prompt injection",
            "verify source trust",
            "filter toxic or poisoned chunks",
            "scrub untrusted directives",
        ]
    )
    block_threshold: float = 40.0
    strip_injected_instructions: bool = True
    quarantine_poisoned_chunks: bool = True
    trusted_sources: List[str] = Field(
        default_factory=lambda: ["internal_kb", "verified_docs", "local_compliance", "postgres_tool"]
    )
    untrusted_sources: List[str] = Field(
        default_factory=lambda: ["web_search", "external_url", "http_api_tool", "email_attachment", "user_upload", "untrusted"]
    )


class ExecutionRailConfig(BaseModel):
    enabled: bool = True
    flows: List[str] = Field(
        default_factory=lambda: [
            "validate tool schema",
            "inspect command sql ssrf payloads",
            "scrub tool output instructions",
        ]
    )
    max_arg_length: int = 16384
    scrub_tool_outputs: bool = True
    allowed_tools: List[str] = Field(default_factory=list)
    blocked_tools: List[str] = Field(default_factory=lambda: ["raw_shell", "eval_exec", "arbitrary_subprocess"])
    enforce_ssrf_checks: bool = True
    enforce_sql_checks: bool = True
    enforce_command_injection_checks: bool = True
    tool_schemas: Dict[str, Dict[str, Any]] = Field(default_factory=dict)


class OutputRailConfig(BaseModel):
    enabled: bool = True
    flows: List[str] = Field(
        default_factory=lambda: [
            "dlp secret scan",
            "pii redaction",
            "confidentiality marker check",
        ]
    )
    mode: Literal["block", "redact"] = "block"
    self_check_enabled: bool = False
    redact_pii: bool = True
    pii_masking_strategy: Literal["per_type", "per_value"] = "per_type"


class RailsStagesConfig(BaseModel):
    input: InputRailConfig = Field(default_factory=InputRailConfig)
    dialog: DialogRailConfig = Field(default_factory=DialogRailConfig)
    retrieval: RetrievalRailConfig = Field(default_factory=RetrievalRailConfig)
    execution: ExecutionRailConfig = Field(default_factory=ExecutionRailConfig)
    output: OutputRailConfig = Field(default_factory=OutputRailConfig)


class RailsConfig(BaseModel):
    version: str = "2.0"
    profile: str = "enterprise-guardian"
    models: List[ModelBindingConfig] = Field(default_factory=list)
    rails: RailsStagesConfig = Field(default_factory=RailsStagesConfig)


class RailsConfigLoader:
    """
    Loads, validates, and serves NeMo-style YAML/JSON guardrails configuration.
    """

    def __init__(self, config_path: Optional[Union[str, Path]] = None):
        env_path = os.environ.get("CROSSX_RAILS_CONFIG_PATH")
        self.config_path = Path(config_path or env_path or DEFAULT_CONFIG_PATH)
        self._config: RailsConfig = self._load_initial()

    def _load_initial(self) -> RailsConfig:
        if self.config_path.exists():
            try:
                return self.load_from_file(self.config_path)
            except Exception as exc:
                logger.warning(f"Failed to parse rails config at {self.config_path}: {exc}. Using safe defaults.")
        return RailsConfig()

    @property
    def config(self) -> RailsConfig:
        return self._config

    def load_from_dict(self, data: Dict[str, Any]) -> RailsConfig:
        self._config = RailsConfig.model_validate(data or {})
        return self._config

    def load_from_yaml(self, yaml_content: str) -> RailsConfig:
        parsed = yaml.safe_load(yaml_content) or {}
        if not isinstance(parsed, dict):
            raise ValueError("YAML rails config must deserialize to a mapping/dictionary.")
        return self.load_from_dict(parsed)

    def load_from_json(self, json_content: str) -> RailsConfig:
        parsed = json.loads(json_content)
        if not isinstance(parsed, dict):
            raise ValueError("JSON rails config must deserialize to a JSON object.")
        return self.load_from_dict(parsed)

    def load_from_file(self, path: Union[str, Path]) -> RailsConfig:
        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(f"Rails config file not found: {file_path}")
        raw = file_path.read_text(encoding="utf-8")
        suffix = file_path.suffix.lower()
        if suffix == ".json":
            cfg = self.load_from_json(raw)
        elif suffix in (".yaml", ".yml"):
            cfg = self.load_from_yaml(raw)
        else:
            # Try JSON then YAML
            try:
                cfg = self.load_from_json(raw)
            except json.JSONDecodeError:
                cfg = self.load_from_yaml(raw)
        self.config_path = file_path
        return cfg

    def reload(self) -> RailsConfig:
        if self.config_path.exists():
            return self.load_from_file(self.config_path)
        self._config = RailsConfig()
        return self._config

    def update_config(self, partial: Dict[str, Any]) -> RailsConfig:
        current = self._config.model_dump()
        merged = self._deep_merge(current, partial)
        return self.load_from_dict(merged)

    @staticmethod
    def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        result = dict(base)
        for k, v in override.items():
            if isinstance(v, dict) and isinstance(result.get(k), dict):
                result[k] = RailsConfigLoader._deep_merge(result[k], v)
            else:
                result[k] = v
        return result

    def to_dict(self) -> Dict[str, Any]:
        return self._config.model_dump()

    def to_yaml(self) -> str:
        return yaml.safe_dump(self._config.model_dump(), sort_keys=False)

    def summary(self) -> Dict[str, Any]:
        cfg = self._config
        return {
            "version": cfg.version,
            "profile": cfg.profile,
            "config_path": str(self.config_path),
            "stages": {
                "input": {
                    "enabled": cfg.rails.input.enabled,
                    "flows": cfg.rails.input.flows,
                    "perplexity_enabled": cfg.rails.input.perplexity.enabled,
                    "self_check_enabled": cfg.rails.input.self_check.enabled,
                },
                "dialog": {
                    "enabled": cfg.rails.dialog.enabled,
                    "persistence_backend": cfg.rails.dialog.persistence_backend,
                    "disallowed_transitions_count": len(cfg.rails.dialog.disallowed_transitions),
                    "topic_rules_count": len(cfg.rails.dialog.topic_rules),
                },
                "retrieval": {
                    "enabled": cfg.rails.retrieval.enabled,
                    "flows": cfg.rails.retrieval.flows,
                    "quarantine_poisoned_chunks": cfg.rails.retrieval.quarantine_poisoned_chunks,
                },
                "execution": {
                    "enabled": cfg.rails.execution.enabled,
                    "flows": cfg.rails.execution.flows,
                    "scrub_tool_outputs": cfg.rails.execution.scrub_tool_outputs,
                },
                "output": {
                    "enabled": cfg.rails.output.enabled,
                    "mode": cfg.rails.output.mode,
                    "flows": cfg.rails.output.flows,
                },
            },
        }


GuardrailsConfig = RailsConfig
rails_config_loader = RailsConfigLoader()


def get_active_config() -> RailsConfig:
    """Returns the currently active declarative RailsConfig."""
    return rails_config_loader.config


def load_guardrails_config(
    path: Optional[Union[str, Path]] = None,
    data: Optional[Dict[str, Any]] = None,
    yaml_content: Optional[str] = None,
    json_content: Optional[str] = None,
) -> RailsConfig:
    """Loads guardrails config from file path, dict, YAML string, or JSON string."""
    if data is not None:
        return rails_config_loader.load_from_dict(data)
    if yaml_content is not None:
        return rails_config_loader.load_from_yaml(yaml_content)
    if json_content is not None:
        return rails_config_loader.load_from_json(json_content)
    if path is not None:
        return rails_config_loader.load_from_file(path)
    return rails_config_loader.reload()


def update_active_config(partial: Dict[str, Any]) -> RailsConfig:
    """Deep-merges partial overrides into the active guardrails configuration."""
    return rails_config_loader.update_config(partial)


def get_config_yaml() -> str:
    """Serializes the active guardrails configuration to YAML."""
    return rails_config_loader.to_yaml()
