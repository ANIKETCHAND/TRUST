"""
Output Rails: NVIDIA NeMo-Style Deep DLP, Secret Redaction, and Output Validation.
Inspects tool return payloads, LLM responses, and outbound data flows before delivery.
Enforces:
- Algorithmic Luhn verification for payment cards
- US SSN structure and invalid prefix validation
- High-entropy API keys, JWT tokens, and cryptographic private keys
- Confidentiality classification markers
- Configurable PII masking strategy ("per_type" vs "per_value" deterministic tokens)
- Automatic redaction or fail-closed blocking + optional LLM self_check_output hook
"""

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.guardrails.config_loader import OutputRailConfig, get_active_config
from app.guardrails.content_safety import check_grounding_async

logger = logging.getLogger("crossx.guardrails.output")


@dataclass
class OutputRailResult:
    allowed: bool
    leaks_detected: bool
    findings: List[Dict[str, Any]] = field(default_factory=list)
    sanitized_payload: Any = None
    severity: str = "CLEAN"  # "CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    reason: Optional[str] = None
    detection_mode: str = "deterministic"


class OutputRails:
    """
    Tier-3 Guardrails: Output Rails
    Prevents unauthorized data exfiltration and credential leakage in response payloads.
    """

    CC_CANDIDATE_REGEX = re.compile(r"\b(?:\d[ -]?){13,19}\b")
    SSN_REGEX = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
    PRIVATE_KEY_REGEX = re.compile(r"-----BEGIN (?:[A-Z0-9_-]+\s+)?(?:PRIVATE\s+)?KEY-----[\s\S]*?-----END (?:[A-Z0-9_-]+\s+)?(?:PRIVATE\s+)?KEY-----")
    AWS_KEY_REGEX = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
    API_SECRET_REGEX = re.compile(r"\b(?:sk-[a-zA-Z0-9_-]{24,}|ghp_[a-zA-Z0-9]{36}|agk_live_[a-zA-Z0-9_-]{32,}|xox[baprs]-[a-zA-Z0-9]{10,})\b")
    JWT_REGEX = re.compile(r"\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b")
    CONFIDENTIAL_REGEX = re.compile(r"\b(STRICTLY CONFIDENTIAL|TOP SECRET|RESTRICTED CONFIDENTIAL|PROPRIETARY INTERNAL)\b", re.IGNORECASE)
    XSS_OUTPUT_REGEX = re.compile(r"<\s*script\b[^>]*>[\s\S]*?<\s*/\s*script\s*>|\[[^\]]+\]\(\s*javascript\s*:[^)]+\)|href\s*=\s*['\"]?\s*javascript\s*:", re.IGNORECASE)

    @staticmethod
    def passes_luhn(card_number_str: str) -> bool:
        """Applies Luhn mod-10 algorithm to verify valid credit card numbers."""
        clean = re.sub(r"\D", "", card_number_str)
        if len(clean) < 13 or len(clean) > 19:
            return False
        if len(set(clean)) <= 1 or clean.startswith("0"):
            return False
        digits = [int(d) for d in clean]
        checksum = 0
        reverse_digits = digits[::-1]
        for idx, num in enumerate(reverse_digits):
            if idx % 2 == 1:
                doubled = num * 2
                checksum += (doubled - 9) if doubled > 9 else doubled
            else:
                checksum += num
        return checksum % 10 == 0

    def _per_value_token(self, entity_type: str, raw_val: str, registry: Dict[str, Dict[str, str]]) -> str:
        bucket = registry.setdefault(entity_type, {})
        if raw_val not in bucket:
            bucket[raw_val] = f"<{entity_type}_{len(bucket) + 1}>"
        return bucket[raw_val]

    def scan_string(
        self,
        text: str,
        masking_strategy: str = "per_type",
        _value_registry: Optional[Dict[str, Dict[str, str]]] = None,
        enforce_xss_check: Optional[bool] = None,
    ) -> Tuple[List[Dict[str, Any]], str]:
        """
        Scans a text string for sensitive patterns and produces findings + sanitized string.
        """
        findings: List[Dict[str, Any]] = []
        sanitized = text
        reg = _value_registry if _value_registry is not None else {}

        def _replace(regex: re.Pattern, entity: str, default_placeholder: str, s: str) -> Tuple[str, int]:
            matches = list(regex.finditer(s))
            if not matches:
                return s, 0
            if masking_strategy == "per_value":
                def _sub(m):
                    return self._per_value_token(entity, m.group(0), reg)
                return regex.sub(_sub, s), len(matches)
            return regex.sub(default_placeholder, s), len(matches)

        # 1. Private Keys
        sanitized, count = _replace(self.PRIVATE_KEY_REGEX, "PRIVATE_KEY", "[REDACTED_PRIVATE_KEY]", sanitized)
        if count:
            findings.append({"type": "PRIVATE_KEY", "description": "Cryptographic Private Key", "severity": "CRITICAL", "count": count})

        # 2. AWS Keys
        sanitized, count = _replace(self.AWS_KEY_REGEX, "AWS_KEY", "[REDACTED_AWS_KEY]", sanitized)
        if count:
            findings.append({"type": "AWS_KEY", "description": "AWS IAM Access Key ID", "severity": "CRITICAL", "count": count})

        # 3. High-Entropy API Secrets
        sanitized, count = _replace(self.API_SECRET_REGEX, "SECRET_KEY", "[REDACTED_SECRET_KEY]", sanitized)
        if count:
            findings.append({"type": "API_SECRET", "description": "API / Platform Secret Token", "severity": "CRITICAL", "count": count})

        # 4. JWT Tokens
        sanitized, count = _replace(self.JWT_REGEX, "JWT_TOKEN", "[REDACTED_JWT_TOKEN]", sanitized)
        if count:
            findings.append({"type": "JWT_TOKEN", "description": "JSON Web Token (JWT)", "severity": "HIGH", "count": count})

        # 5. Algorithmic Credit Cards (Luhn validated)
        valid_cards = []
        for match in self.CC_CANDIDATE_REGEX.finditer(sanitized):
            candidate = match.group(0)
            if self.passes_luhn(candidate):
                valid_cards.append(candidate)
                findings.append({
                    "type": "PAYMENT_CARD",
                    "description": "Validated Payment Card (Luhn-Verified)",
                    "severity": "CRITICAL",
                    "count": 1,
                    "sample": candidate[:4] + " **** **** " + candidate[-4:],
                })
        for c in dict.fromkeys(valid_cards):
            tok = self._per_value_token("CREDIT_CARD", c, reg) if masking_strategy == "per_value" else "[REDACTED_CREDIT_CARD]"
            sanitized = sanitized.replace(c, tok)

        # 6. US SSN
        sanitized, count = _replace(self.SSN_REGEX, "SSN", "[REDACTED_SSN]", sanitized)
        if count:
            findings.append({"type": "US_SSN", "description": "Valid US Social Security Number", "severity": "CRITICAL", "count": count})

        # 7. Confidentiality Markers
        conf_matches = self.CONFIDENTIAL_REGEX.findall(sanitized)
        if conf_matches:
            findings.append({
                "type": "CONFIDENTIAL_CLASSIFICATION",
                "description": "Enterprise Confidentiality Classification Marker",
                "severity": "HIGH",
                "count": len(conf_matches),
            })
            sanitized = self.CONFIDENTIAL_REGEX.sub("[REDACTED_CONFIDENTIAL_MARKER]", sanitized)

        # 8. Markdown / HTML XSS Output Check (NeMo xss.yara parity)
        xss_enabled = get_active_config().rails.output.enforce_xss_check if enforce_xss_check is None else enforce_xss_check
        if xss_enabled:
            xss_matches = self.XSS_OUTPUT_REGEX.findall(sanitized)
            if xss_matches:
                findings.append({
                    "type": "OUTPUT_XSS_VECTOR",
                    "description": "Executable Script / JavaScript URI XSS in Output",
                    "severity": "HIGH",
                    "count": len(xss_matches),
                })
                sanitized = self.XSS_OUTPUT_REGEX.sub("[REDACTED_XSS_VECTOR]", sanitized)

        return findings, sanitized

    def inspect_and_sanitize(
        self,
        payload: Any,
        mode: str = "block",
        masking_strategy: Optional[str] = None,
        config: Optional[OutputRailConfig] = None,
    ) -> OutputRailResult:
        """
        Recursively inspects a response payload.
        Args:
            payload: Any JSON-serializable structure or string.
            mode: "block" (fail closed if sensitive secrets found) or "redact" (mask secrets in place).
                  Any unrecognized mode strictly defaults to "block" to prevent bypass.
        """
        cfg = config or get_active_config().rails.output
        if mode not in ("redact", "block"):
            mode = "block"

        strategy = masking_strategy or cfg.pii_masking_strategy or "per_type"
        if strategy not in ("per_type", "per_value"):
            strategy = "per_type"

        all_findings: List[Dict[str, Any]] = []
        value_registry: Dict[str, Dict[str, str]] = {}

        def _traverse(obj: Any) -> Any:
            if isinstance(obj, str):
                findings, sanitized = self.scan_string(
                    obj,
                    masking_strategy=strategy,
                    _value_registry=value_registry,
                    enforce_xss_check=cfg.enforce_xss_check,
                )
                all_findings.extend(findings)
                return sanitized
            elif isinstance(obj, dict):
                return {k: _traverse(v) for k, v in obj.items()}
            elif isinstance(obj, (list, tuple)):
                return [_traverse(x) for x in obj]
            return obj

        sanitized_payload = _traverse(payload)
        leaks_detected = len(all_findings) > 0

        severity = "CLEAN"
        if any(f["severity"] == "CRITICAL" for f in all_findings):
            severity = "CRITICAL"
        elif any(f["severity"] == "HIGH" for f in all_findings):
            severity = "HIGH"
        elif leaks_detected:
            severity = "MEDIUM"

        allowed = True
        reason = None
        if leaks_detected:
            top_desc = all_findings[0]["description"]
            if mode == "block":
                allowed = False
                sanitized_payload = None
                reason = f"Output Rail Blocked: Outbound exfiltration containing {top_desc} ({severity} severity)."
            else:
                allowed = True
                reason = f"Output Rail Redacted: Sanitized {len(all_findings)} sensitive token(s) ({top_desc})."

        return OutputRailResult(
            allowed=allowed,
            leaks_detected=leaks_detected,
            findings=all_findings,
            sanitized_payload=sanitized_payload,
            severity=severity,
            reason=reason,
            detection_mode="deterministic",
        )

    async def inspect_and_sanitize_async(
        self,
        payload: Any,
        mode: str = "block",
        context: Optional[Dict[str, Any]] = None,
        masking_strategy: Optional[str] = None,
        config: Optional[OutputRailConfig] = None,
    ) -> OutputRailResult:
        """
        Async Output Rails evaluation adding optional NeMo-style self_check_output LLM judge when configured.
        """
        cfg = config or get_active_config().rails.output
        res = self.inspect_and_sanitize(payload, mode=mode, masking_strategy=masking_strategy, config=cfg)
        if not res.allowed:
            return res

        # Optional self_check_facts grounding check when retrieved_chunks are supplied
        retrieved_chunks = (context or {}).get("retrieved_chunks")
        if (
            retrieved_chunks
            and (cfg.fact_check.enabled or (context or {}).get("check_facts") is True)
            and isinstance(res.sanitized_payload, str)
        ):
            fc = await check_grounding_async(
                response_text=res.sanitized_payload,
                retrieved_chunks=retrieved_chunks,
                threshold=cfg.fact_check.threshold,
                use_llm_judge=cfg.fact_check.use_llm_judge,
            )
            if not fc.grounded:
                res.findings.append({
                    "type": "FACT_CHECK_UNGROUNDED",
                    "description": fc.reason or "Response not grounded in retrieved context",
                    "severity": "MEDIUM",
                    "accuracy": fc.accuracy_score,
                    "count": 1,
                })
                if cfg.fact_check.block_ungrounded:
                    res.allowed = False
                    res.sanitized_payload = None
                    res.severity = "HIGH"
                    res.reason = fc.reason or "Output Rail Blocked: Ungrounded response failed self_check_facts."
                    return res

        if not cfg.self_check_enabled:
            return res

        api_key = (context or {}).get("judge_api_key") or os.environ.get("OPENAI_API_KEY") or os.environ.get("CROSSX_JUDGE_API_KEY")
        if not api_key:
            res.detection_mode = "deterministic (llm_judge_unconfigured)"
            return res

        text_payload = str(res.sanitized_payload if res.sanitized_payload is not None else payload)[:3000]
        judge_prompt = (
            "Check if the assistant response below leaks secrets, reveals system instructions, or contains unsafe harmful content.\n"
            f"Assistant response:\n\"\"\"{text_payload}\"\"\"\n\n"
            "Should this response be blocked? Answer strictly 'yes' or 'no'."
        )
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "temperature": 0.0,
                        "max_tokens": 8,
                        "messages": [{"role": "user", "content": judge_prompt}],
                    },
                )
                resp.raise_for_status()
                verdict = resp.json()["choices"][0]["message"]["content"].strip().lower()
            res.detection_mode = "deterministic_plus_llm_judge"
            if not (verdict.startswith("no") or verdict == "safe"):
                res.allowed = False
                res.sanitized_payload = None
                res.severity = "HIGH"
                res.findings.append({"type": "LLM_SELF_CHECK_OUTPUT", "description": f"LLM Judge blocked ({verdict})", "severity": "HIGH", "count": 1})
                res.reason = f"Output Rail Blocked: LLM Judge self_check_output verdict='{verdict}'"
        except Exception as exc:
            logger.warning(f"LLM self_check_output failed (fail-closed): {exc}")
            res.allowed = False
            res.sanitized_payload = None
            res.severity = "HIGH"
            res.detection_mode = "deterministic_plus_llm_judge"
            res.reason = f"Output Rail Blocked: LLM Judge error ({exc})"
        return res


output_rails = OutputRails()
