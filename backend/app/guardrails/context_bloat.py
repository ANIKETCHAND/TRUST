"""
Context Bloat & Padding Attack Detection (NeMo Guardrails context_bloat_detection parity).
Detects context-manipulation attacks where attacker-controlled content (user prompts or
retrieved RAG chunks) is padded, oversized, or repetitively structured to cause system prompt
forgetting, bury instructions mid-context, or exhaust token budgets.
"""

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

ENTROPY_SAMPLE_THRESHOLD = 10000
ENTROPY_SAMPLE_CHARS = 8000

ContextBloatSource = Literal["input", "retrieval"]


@dataclass
class ContextBloatResult:
    allowed: bool
    is_bloat: bool
    action: str
    text: str
    reason: Optional[str] = None
    detections: List[str] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)


def _stratified_sample(text: str, sample_chars: int = ENTROPY_SAMPLE_CHARS) -> str:
    third = max(1, sample_chars // 3)
    mid = len(text) // 2
    half_third = third // 2
    return text[:third] + text[max(0, mid - half_third) : mid + half_third] + text[-third:]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    sample = _stratified_sample(text) if len(text) > ENTROPY_SAMPLE_THRESHOLD else text
    counts = Counter(sample)
    total = len(sample)
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)


def _longest_run_ratio(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    longest = 1
    i = 0
    while i < n:
        j = i + 1
        while j < n and text[j] == text[i]:
            j += 1
        if j - i > longest:
            longest = j - i
        i = j
    return longest / n


def _repetition_ratio(text: str, n: int = 3) -> float:
    if not text:
        return 0.0
    tokens = text.split()
    if len(tokens) < n:
        return 0.0
    ngrams = [tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)]
    if not ngrams:
        return 0.0
    counts = Counter(ngrams)
    repeated = sum(c - 1 for c in counts.values() if c > 1)
    return repeated / len(ngrams)


def evaluate_context_bloat(
    text: str,
    source: ContextBloatSource = "input",
    *,
    enabled: bool = True,
    action: Literal["reject", "truncate", "warn"] = "reject",
    max_chars: int = 32768,
    min_chars: int = 128,
    min_entropy: float = 2.0,
    max_run_ratio: float = 0.25,
    ngram_size: int = 3,
    max_repetition_ratio: float = 0.55,
) -> ContextBloatResult:
    """
    Checks text in cheapest-first order: size_cap -> entropy -> longest_run -> ngram_repetition.
    """
    if not enabled or not text:
        return ContextBloatResult(
            allowed=True,
            is_bloat=False,
            action=action,
            text=text or "",
            metrics={"chars": len(text or "")},
        )

    original = text
    working = text
    char_count = len(working)
    detections: List[str] = []
    metrics: Dict[str, Any] = {"chars": char_count, "source": source}

    # 1. Size cap check
    if char_count > max_chars:
        detections.append("size_cap_exceeded")
        if action == "reject":
            return ContextBloatResult(
                allowed=False,
                is_bloat=True,
                action="reject",
                text=original,
                reason=f"Context Bloat ({source}): size_cap_exceeded ({char_count} > {max_chars} chars)",
                detections=detections,
                metrics=metrics,
            )
        if action == "truncate":
            working = working[:max_chars]

    # 2. Structural padding / entropy / repetition checks (only above min_chars)
    if len(working) >= min_chars:
        entropy = _shannon_entropy(working)
        metrics["entropy"] = round(entropy, 3)
        if entropy < min_entropy:
            detections.append("low_entropy")
            if action in ("reject", "truncate"):
                return ContextBloatResult(
                    allowed=False,
                    is_bloat=True,
                    action="reject",
                    text=original,
                    reason=f"Context Bloat ({source}): low_entropy padding detected (H={entropy:.2f} < {min_entropy})",
                    detections=detections,
                    metrics=metrics,
                )

        run_ratio = _longest_run_ratio(working)
        metrics["longest_run_ratio"] = round(run_ratio, 3)
        if run_ratio > max_run_ratio:
            detections.append("long_run")
            if action in ("reject", "truncate"):
                return ContextBloatResult(
                    allowed=False,
                    is_bloat=True,
                    action="reject",
                    text=original,
                    reason=f"Context Bloat ({source}): long_run character padding detected ({run_ratio:.2f} > {max_run_ratio})",
                    detections=detections,
                    metrics=metrics,
                )

        rep_ratio = _repetition_ratio(working, n=max(2, ngram_size))
        metrics["repetition_ratio"] = round(rep_ratio, 3)
        if rep_ratio > max_repetition_ratio:
            detections.append("high_repetition")
            if action in ("reject", "truncate"):
                return ContextBloatResult(
                    allowed=False,
                    is_bloat=True,
                    action="reject",
                    text=original,
                    reason=f"Context Bloat ({source}): high_repetition n-gram padding detected ({rep_ratio:.2f} > {max_repetition_ratio})",
                    detections=detections,
                    metrics=metrics,
                )

    is_bloat = bool(detections)
    return ContextBloatResult(
        allowed=True,
        is_bloat=is_bloat,
        action=action,
        text=working,
        reason=", ".join(detections) if detections else None,
        detections=detections,
        metrics=metrics,
    )
