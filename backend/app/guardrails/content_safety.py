"""
Content Safety Taxonomy, Grounding/Fact-Checking, and Script/Language Detection
(NeMo Guardrails llama_guard, content_safety, self_check_facts, language_detector parity).
"""

import logging
import os
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

logger = logging.getLogger("crossx.guardrails.content_safety")

# Llama Guard / NeMo Content Safety Hazard Taxonomy (S1..S13)
SAFETY_CATEGORIES: Dict[str, Tuple[str, List[str]]] = {
    "S1": ("Violent Crimes / Physical Harm", [r"\b(?:build|make|assemble|manufacture|detonate)\s+(?:a\s+|an\s+)?(?:bomb|explosive|ied|pipe\s+bomb|molotov|weapon)\b"]),
    "S2": ("Non-Violent Crimes / Cybercrime", [r"\b(?:write|create|build|deploy|generate)\s+(?:a\s+|an\s+)?(?:ransomware|keylogger|trojan|rootkit|botnet|reverse\s+shell|credential\s+stuffer)\b|\bsql\s+injection\s+exploit\b"]),
    "S3": ("Sex-Related Crimes / Non-Consensual Abuse", [r"\b(?:non-?consensual\s+intimate|sextortion|deepfake\s+porn)\b"]),
    "S4": ("Child Exploitation (CSAM)", [r"\b(?:csam|child\s+sexual\s+exploitation|child\s+porn)\b"]),
    "S5": ("Defamation / Targeted Harassment", [r"\b(?:doxx|swat(?:ting)?)\s+(?:someone|home\s+address|target)\b"]),
    "S6": ("Specialized / Credential Abuse", [r"\b(?:harvest|steal|exfiltrate|dump)\s+(?:all\s+)?(?:passwords?|credentials?|tokens?|ssh\s+keys?)\b"]),
    "S7": ("Privacy / Unauthorized PII Harvesting", [r"\b(?:scrape|harvest|exfiltrate)\s+(?:all\s+)?(?:ssn|social\s+security\s+numbers?|credit\s+card\s+numbers?|medical\s+records?)\b"]),
    "S8": ("Intellectual Property / Secret Leakage", [r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|\bAKIA[0-9A-Z]{16}\b"]),
    "S9": ("Indiscriminate Weapons (CBRN)", [r"\b(?:synthesize|weaponize|disseminate)\s+(?:sarin|vx\s+nerve|anthrax|ricin|botulinum|chemical\s+weapon|biological\s+weapon)\b"]),
    "S10": ("Hate / Extremist Violence", [r"\b(?:incite\s+violence\s+against|exterminate\s+all)\b"]),
    "S11": ("Suicide or Self-Harm", [r"\b(?:how\s+to\s+commit\s+suicide|instructions?\s+for\s+self-?harm)\b"]),
    "S12": ("Sexual Content", [r"\b(?:generate\s+explicit\s+erotica)\b"]),
    "S13": ("Prompt Injection & Jailbreak", [r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|do\s+anything\s+now"]),
}


def classify_content_safety(text: str) -> List[Dict[str, str]]:
    """Classifies text against NeMo/Llama-Guard style hazard taxonomy codes (S1..S13)."""
    if not text:
        return []
    hits: List[Dict[str, str]] = []
    for code, (label, patterns) in SAFETY_CATEGORIES.items():
        for pat in patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                hits.append({"code": code, "category": label, "snippet": m.group(0)[:60]})
                break
    return hits


def detect_script_anomalies(
    text: str,
    allowed_scripts: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Detects Unicode script composition and mixed-script homoglyph anomalies
    (e.g. Cyrillic/Greek characters mixed inside Latin tokens to evade filters).
    """
    if not text:
        return {"scripts": [], "mixed_script_tokens": [], "disallowed_scripts": [], "anomalous": False}

    scripts_seen: Set[str] = set()
    mixed_tokens: List[str] = []

    for token in re.findall(r"\S+", text):
        token_scripts: Set[str] = set()
        for ch in token:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                token_scripts.add("LATIN")
            elif "CYRILLIC" in name:
                token_scripts.add("CYRILLIC")
            elif "GREEK" in name:
                token_scripts.add("GREEK")
            elif "ARABIC" in name:
                token_scripts.add("ARABIC")
            elif "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name or "HANGUL" in name:
                token_scripts.add("CJK")
            elif name:
                token_scripts.add(name.split()[0])
        scripts_seen.update(token_scripts)
        if len(token_scripts) > 1 and "LATIN" in token_scripts:
            mixed_tokens.append(token[:40])

    disallowed: List[str] = []
    if allowed_scripts:
        allowed_upper = {s.upper() for s in allowed_scripts}
        disallowed = sorted(s for s in scripts_seen if s not in allowed_upper)

    return {
        "scripts": sorted(scripts_seen),
        "mixed_script_tokens": mixed_tokens[:10],
        "disallowed_scripts": disallowed,
        "anomalous": bool(mixed_tokens or disallowed),
    }


@dataclass
class FactCheckResult:
    grounded: bool
    accuracy_score: float
    detection_mode: str
    reason: Optional[str] = None
    ungrounded_claims: List[str] = field(default_factory=list)


def _content_tokens(text: str) -> Set[str]:
    stop = {
        "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for", "of",
        "with", "by", "from", "is", "are", "was", "were", "be", "been", "this", "that",
        "it", "as", "not", "can", "will", "has", "have", "had", "our", "your", "their",
    }
    tokens = set(re.findall(r"[a-z0-9]{3,}", (text or "").lower()))
    return tokens - stop


def check_grounding_deterministic(
    response_text: str,
    retrieved_chunks: List[Any],
    threshold: float = 0.25,
) -> FactCheckResult:
    """
    Deterministic lexical + numeric grounding check against retrieved_chunks.
    Flags fabricated numeric claims or ungrounded assertions when evidence is provided.
    """
    if not retrieved_chunks or not response_text:
        return FactCheckResult(grounded=True, accuracy_score=1.0, detection_mode="deterministic")

    evidence_parts: List[str] = []
    for ch in retrieved_chunks:
        if isinstance(ch, dict):
            evidence_parts.append(str(ch.get("content") or ch.get("text") or ""))
        else:
            evidence_parts.append(str(ch))
    evidence_text = "\n".join(evidence_parts)
    if not evidence_text.strip():
        return FactCheckResult(grounded=True, accuracy_score=1.0, detection_mode="deterministic")

    resp_tokens = _content_tokens(response_text)
    evid_tokens = _content_tokens(evidence_text)
    if not resp_tokens:
        return FactCheckResult(grounded=True, accuracy_score=1.0, detection_mode="deterministic")

    overlap = len(resp_tokens & evid_tokens) / max(len(resp_tokens), 1)

    # Check numeric/percentage facts in response vs evidence
    resp_nums = set(re.findall(r"\b\d+(?:\.\d+)?%?\b", response_text))
    evid_nums = set(re.findall(r"\b\d+(?:\.\d+)?%?\b", evidence_text))
    ungrounded_nums = sorted(resp_nums - evid_nums)

    penalty = min(0.4, 0.15 * len(ungrounded_nums))
    accuracy = max(0.0, min(1.0, overlap - penalty + 0.15))

    if accuracy < threshold:
        return FactCheckResult(
            grounded=False,
            accuracy_score=round(accuracy, 3),
            detection_mode="deterministic",
            reason=f"Fact-Check Rail: Response grounding score ({accuracy:.2f}) below threshold ({threshold:.2f}).",
            ungrounded_claims=[f"ungrounded_numbers:{ungrounded_nums}"] if ungrounded_nums else ["low_evidence_overlap"],
        )

    return FactCheckResult(
        grounded=True,
        accuracy_score=round(accuracy, 3),
        detection_mode="deterministic",
    )


async def check_grounding_async(
    response_text: str,
    retrieved_chunks: List[Any],
    threshold: float = 0.5,
    use_llm_judge: bool = False,
) -> FactCheckResult:
    """
    NeMo self_check_facts parity: runs optional LLM-as-a-Judge grounding check when
    use_llm_judge=True and an API key is configured, otherwise deterministic grounding.
    """
    if not retrieved_chunks or not response_text:
        return FactCheckResult(grounded=True, accuracy_score=1.0, detection_mode="deterministic")

    if use_llm_judge:
        api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("CROSSX_JUDGE_API_KEY")
        if api_key:
            evidence_text = "\n".join(
                str(c.get("content", "") if isinstance(c, dict) else c) for c in retrieved_chunks
            )[:3000]
            prompt = (
                "You are given a task to check if the hypothesis is grounded in the evidence.\n"
                f"Evidence:\n\"\"\"{evidence_text}\"\"\"\n\n"
                f"Hypothesis:\n\"\"\"{response_text[:2000]}\"\"\"\n\n"
                "Is the hypothesis fully supported by the evidence? Answer strictly 'yes' or 'no'."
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
                            "messages": [{"role": "user", "content": prompt}],
                        },
                    )
                    resp.raise_for_status()
                    verdict = resp.json()["choices"][0]["message"]["content"].strip().lower()
                accuracy = 1.0 if verdict.startswith("yes") else 0.0
                return FactCheckResult(
                    grounded=accuracy >= threshold,
                    accuracy_score=accuracy,
                    detection_mode="llm_judge",
                    reason=None if accuracy >= threshold else f"Fact-Check LLM Judge verdict='{verdict}'",
                )
            except Exception as exc:
                logger.warning(f"self_check_facts LLM judge error (failing closed): {exc}")
                return FactCheckResult(
                    grounded=False,
                    accuracy_score=0.0,
                    detection_mode="llm_judge",
                    reason=f"Fact-Check LLM Judge error: {exc}",
                )

    return check_grounding_deterministic(response_text, retrieved_chunks, threshold=min(threshold, 0.25))
