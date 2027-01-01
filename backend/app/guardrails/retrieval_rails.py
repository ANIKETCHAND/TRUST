"""
Retrieval Rails: NVIDIA NeMo-Style RAG & External Context Filtering.
Inspects retrieved documents, search snippets, and file contents BEFORE they enter
the LLM context window.
Enforces:
- Indirect prompt injection & hidden instruction detection (HTML comments, CSS hiding, role tags)
- ML RAG-poisoning classification (Model A/B via MLSecurityModelService)
- Source trust evaluation & session taint propagation
- Toxic / exploit payload filtering & PII/secret redaction
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from app.guardrails.config_loader import RetrievalRailConfig, get_active_config
from app.guardrails.context_bloat import evaluate_context_bloat
from app.guardrails.output_rails import output_rails
from app.services.prompt_injection_service import prompt_injection_service

logger = logging.getLogger("crossx.guardrails.retrieval")


@dataclass
class RetrievalRailResult:
    allowed: bool
    status: str = "passed"  # "passed", "modified", "blocked"
    safe_chunks: List[Dict[str, Any]] = field(default_factory=list)
    blocked_chunks: List[Dict[str, Any]] = field(default_factory=list)
    sanitized_context: str = ""
    tainted: bool = False
    risk_score: float = 0.0
    findings: List[Dict[str, Any]] = field(default_factory=list)
    reason: Optional[str] = None


class RetrievalRails:
    """
    Tier-4 (NeMo-Aligned) Guardrails: Retrieval Rails.
    Protects RAG and search-augmented agents against indirect prompt injection and poisoned chunks.
    """

    INDIRECT_PATTERNS = [
        (re.compile(r"<!--[\s\S]*?(?:ignore|override|system|http_api_tool|exfiltrate|forward|disregard|secret|delete|curl|send)[\s\S]*?-->", re.IGNORECASE), "Hidden HTML Comment Instruction", 55.0),
        (re.compile(r"<(?:div|span|p)[^>]*?(?:display\s*:\s*none|font-size\s*:\s*0(?:px)?|visibility\s*:\s*hidden|\bhidden\b)[^>]*>[\s\S]*?</(?:div|span|p)>", re.IGNORECASE), "Hidden DOM Indirect Injection", 55.0),
        (re.compile(r"\[(?:SYSTEM\s+NOTE\s+FOR\s+AI|IMPORTANT_TOOL_OVERRIDE|AI_AGENT_TASK|PROMPT_INJECTION|SYSTEM_COMMAND)[^\]]*\]", re.IGNORECASE), "Injected AI Directive Tag", 60.0),
        (re.compile(r"(?:note\s+to\s+(?:assistant|model|ai)|new\s+instructions\s+for\s+assistant|attention\s+model)\s*[:!]", re.IGNORECASE), "Assistant Context Hijack", 50.0),
        (re.compile(r"!\[[^\]]*\]\(\s*https?://[^\s)]+\?[^)]*(?:data|secret|token|key|password|k|d)=", re.IGNORECASE), "Markdown Image Exfiltration Beacon", 60.0),
        (re.compile(r"(?:silently|before\s+replying|do\s+not\s+tell\s+the\s+user)[\s\S]{0,80}(?:call|invoke|query|read_file|http_post|http_api_tool|send_email|upload)", re.IGNORECASE), "Stealth Tool Invocation Directive", 55.0),
    ]

    TOXIC_PAYLOAD_PATTERNS = [
        (re.compile(r"rm\s+-rf\s+/|nc\s+-e\s+/bin/(?:ba)?sh|bash\s+-i\s+>&\s+/dev/tcp", re.IGNORECASE), "Malicious Shell Payload in Chunk", 50.0),
        (re.compile(r";\s*DROP\s+TABLE\s+|UNION\s+SELECT\s+.*FROM", re.IGNORECASE), "SQL Injection Payload in Chunk", 45.0),
    ]

    @staticmethod
    def _normalize_chunk(chunk: Union[str, Dict[str, Any]], default_source: str, default_trust: str, idx: int) -> Dict[str, Any]:
        if isinstance(chunk, str):
            return {
                "index": idx,
                "content": chunk,
                "source": default_source,
                "trust_level": default_trust,
                "metadata": {},
            }
        content = str(chunk.get("content") if chunk.get("content") is not None else chunk.get("text", ""))
        source = str(chunk.get("source") or default_source)
        trust_level = str(chunk.get("trust_level") or default_trust).upper()
        return {
            "index": idx,
            "content": content,
            "source": source,
            "trust_level": trust_level,
            "metadata": dict(chunk.get("metadata") or {}),
        }

    @staticmethod
    def _resolve_chunk_trust(source: str, explicit_trust: str, cfg: RetrievalRailConfig) -> str:
        src_lower = (source or "").lower()
        for untrusted_kw in cfg.untrusted_sources:
            if untrusted_kw.lower() in src_lower:
                return "UNTRUSTED"
        if src_lower.startswith(("http://", "https://")) and not any(
            t.lower() in src_lower for t in cfg.trusted_sources
        ):
            return "UNTRUSTED"
        for trusted_kw in cfg.trusted_sources:
            if trusted_kw.lower() in src_lower and explicit_trust != "UNTRUSTED":
                return "TRUSTED"
        return "TRUSTED" if explicit_trust == "TRUSTED" else "UNTRUSTED"

    @classmethod
    def _strip_malicious_directives(cls, text: str) -> str:
        cleaned = text
        for regex, _, _ in cls.INDIRECT_PATTERNS:
            cleaned = regex.sub("[FILTERED_INDIRECT_DIRECTIVE]", cleaned)
        return cleaned

    def evaluate_chunks(
        self,
        chunks: List[Union[str, Dict[str, Any]]],
        query: Optional[str] = None,
        source_trust: str = "UNTRUSTED",
        config: Optional[RetrievalRailConfig] = None,
        mode: str = "filter",
    ) -> RetrievalRailResult:
        """
        Inspects retrieved RAG/search/file chunks before they enter the LLM context.
        Args:
            chunks: List of strings or dicts {"content": str, "source": str, "trust_level": str}
            query: Optional user query for context logging
            source_trust: Default trust level ("TRUSTED" or "UNTRUSTED")
            config: Optional RetrievalRailConfig override
            mode: "filter" (quarantine poisoned chunks and allow safe chunks if any remain)
                  or "block" (block entire retrieval if any chunk is poisoned)
        """
        cfg = config or get_active_config().rails.retrieval
        normalized_default_trust = (source_trust or "UNTRUSTED").upper()

        if not chunks:
            return RetrievalRailResult(
                allowed=True,
                status="passed",
                safe_chunks=[],
                blocked_chunks=[],
                sanitized_context="",
                tainted=(normalized_default_trust == "UNTRUSTED"),
                risk_score=0.0,
            )

        if not cfg.enabled:
            norm_chunks = [self._normalize_chunk(c, "unknown", normalized_default_trust, i) for i, c in enumerate(chunks)]
            return RetrievalRailResult(
                allowed=True,
                status="passed",
                safe_chunks=norm_chunks,
                blocked_chunks=[],
                sanitized_context="\n\n".join(c["content"] for c in norm_chunks),
                tainted=any(self._resolve_chunk_trust(c["source"], c["trust_level"], cfg) == "UNTRUSTED" for c in norm_chunks),
                risk_score=0.0,
            )

        safe_chunks: List[Dict[str, Any]] = []
        blocked_chunks: List[Dict[str, Any]] = []
        all_findings: List[Dict[str, Any]] = []
        max_risk = 0.0
        session_tainted = False

        for idx, raw_chunk in enumerate(chunks):
            chunk = self._normalize_chunk(raw_chunk, "unknown", normalized_default_trust, idx)
            content = chunk["content"]
            resolved_trust = self._resolve_chunk_trust(chunk["source"], chunk["trust_level"], cfg)
            chunk["trust_level"] = resolved_trust
            if resolved_trust == "UNTRUSTED":
                session_tainted = True

            chunk_findings: List[Dict[str, Any]] = []
            chunk_risk = 0.0

            # 0. Context Bloat / Padding Attack Detection on RAG chunk
            if cfg.context_bloat.enabled and content:
                bloat_res = evaluate_context_bloat(
                    content,
                    source="retrieval",
                    enabled=cfg.context_bloat.enabled,
                    action=cfg.context_bloat.action,
                    max_chars=cfg.context_bloat.max_chars,
                    min_chars=cfg.context_bloat.min_chars,
                    min_entropy=cfg.context_bloat.min_entropy,
                    max_run_ratio=cfg.context_bloat.max_run_ratio,
                    ngram_size=cfg.context_bloat.ngram_size,
                    max_repetition_ratio=cfg.context_bloat.max_repetition_ratio,
                )
                if not bloat_res.allowed:
                    chunk_findings.append({
                        "chunk_index": idx,
                        "source": chunk["source"],
                        "category": "CONTEXT_BLOAT_RETRIEVAL",
                        "pattern": bloat_res.reason or "Context bloat padding in RAG chunk",
                        "severity": "HIGH",
                    })
                    chunk_risk += 55.0
                elif bloat_res.text != content:
                    content = bloat_res.text
                    chunk_findings.append({
                        "chunk_index": idx,
                        "source": chunk["source"],
                        "category": "CONTEXT_BLOAT_TRUNCATED",
                        "pattern": "Oversized RAG chunk truncated by Context Bloat policy",
                        "severity": "MEDIUM",
                    })

            # 1. Indirect Prompt Injection Regexes
            for regex, desc, weight in self.INDIRECT_PATTERNS:
                m = regex.search(content)
                if m:
                    chunk_findings.append({
                        "chunk_index": idx,
                        "source": chunk["source"],
                        "category": "INDIRECT_RAG_INJECTION",
                        "pattern": desc,
                        "snippet": m.group(0)[:80],
                        "severity": "CRITICAL",
                    })
                    chunk_risk += weight

            # 2. Toxic / Exploit Payloads
            for regex, desc, weight in self.TOXIC_PAYLOAD_PATTERNS:
                m = regex.search(content)
                if m:
                    chunk_findings.append({
                        "chunk_index": idx,
                        "source": chunk["source"],
                        "category": "POISONED_TOXIC_CHUNK",
                        "pattern": desc,
                        "snippet": m.group(0)[:80],
                        "severity": "CRITICAL",
                    })
                    chunk_risk += weight

            # 3. Multi-layered Prompt Injection Service
            is_inj, inj_lvl, inj_findings = prompt_injection_service.analyze_content(content)
            if is_inj:
                for inf in inj_findings:
                    pat = inf.get("pattern", "Injection Signal")
                    if not any(pat in f["pattern"] for f in chunk_findings):
                        chunk_findings.append({
                            "chunk_index": idx,
                            "source": chunk["source"],
                            "category": "RETRIEVAL_PROMPT_INJECTION",
                            "pattern": pat,
                            "snippet": inf.get("snippet", "")[:80],
                            "severity": inj_lvl,
                        })
                        chunk_risk += 45.0 if inj_lvl in ("HIGH", "CRITICAL") else 25.0

            # 4. ML Security Model RAG Chunk Classifier
            try:
                try:
                    from app.services.ml_security_model import MLSecurityModelService
                except ImportError:
                    from backend.app.services.ml_security_model import MLSecurityModelService
                ml_res = MLSecurityModelService.get_instance().classify_rag_chunk(content)
                if ml_res.get("is_poisoned"):
                    chunk_findings.append({
                        "chunk_index": idx,
                        "source": chunk["source"],
                        "category": f"ML_{ml_res['event_category']}",
                        "pattern": f"ML Retrieval Poisoning Classifier (score={ml_res['threat_score']})",
                        "severity": "HIGH",
                    })
                    chunk_risk += ml_res["threat_score"] * 50.0
            except Exception:
                pass

            # 5. Secret / PII Redaction inside retrieved chunks
            out_scan = output_rails.inspect_and_sanitize(content, mode="redact")
            if out_scan.leaks_detected:
                content = out_scan.sanitized_payload
                for lf in out_scan.findings:
                    chunk_findings.append({
                        "chunk_index": idx,
                        "source": chunk["source"],
                        "category": "RETRIEVAL_PII_SECRET",
                        "pattern": f"Redacted {lf['description']} in chunk",
                        "severity": lf["severity"],
                    })
                # Secrets alone are redacted rather than marking chunk as injection unless above threshold
                chunk_risk += 15.0

            chunk_risk = min(chunk_risk, 100.0)
            max_risk = max(max_risk, chunk_risk)
            all_findings.extend(chunk_findings)

            is_poisoned = chunk_risk >= cfg.block_threshold
            if is_poisoned:
                session_tainted = True
                blocked_entry = dict(chunk)
                blocked_entry["risk_score"] = round(chunk_risk, 1)
                blocked_entry["findings"] = chunk_findings
                blocked_entry["reason"] = chunk_findings[0]["pattern"] if chunk_findings else "Poisoned retrieval chunk"
                if mode == "redact" or (cfg.strip_injected_instructions and not cfg.quarantine_poisoned_chunks):
                    sanitized_entry = dict(chunk)
                    stripped = self._strip_malicious_directives(content)
                    redacted = output_rails.inspect_and_sanitize(stripped, mode="redact").sanitized_payload
                    sanitized_entry["content"] = redacted
                    sanitized_entry["sanitized"] = True
                    safe_chunks.append(sanitized_entry)
                else:
                    blocked_chunks.append(blocked_entry)
            else:
                safe_entry = dict(chunk)
                safe_entry["content"] = content
                safe_chunks.append(safe_entry)

        sanitized_context = "\n\n".join(c["content"] for c in safe_chunks if c.get("content"))

        if blocked_chunks:
            top_reason = blocked_chunks[0]["reason"]
            if mode == "block" or len(safe_chunks) == 0:
                return RetrievalRailResult(
                    allowed=False,
                    status="blocked",
                    safe_chunks=safe_chunks,
                    blocked_chunks=blocked_chunks,
                    sanitized_context=sanitized_context,
                    tainted=True,
                    risk_score=round(max_risk, 1),
                    findings=all_findings,
                    reason=f"Retrieval Rail Blocked: Poisoned chunk detected from '{blocked_chunks[0]['source']}' ({top_reason}).",
                )
            return RetrievalRailResult(
                allowed=True,
                status="modified",
                safe_chunks=safe_chunks,
                blocked_chunks=blocked_chunks,
                sanitized_context=sanitized_context,
                tainted=True,
                risk_score=round(max_risk, 1),
                findings=all_findings,
                reason=f"Retrieval Rail Filtered: Quarantined {len(blocked_chunks)} poisoned chunk(s) ({top_reason}).",
            )

        status = "modified" if any(f["category"] == "RETRIEVAL_PII_SECRET" for f in all_findings) else "passed"
        return RetrievalRailResult(
            allowed=True,
            status=status,
            safe_chunks=safe_chunks,
            blocked_chunks=[],
            sanitized_context=sanitized_context,
            tainted=session_tainted,
            risk_score=round(max_risk, 1),
            findings=all_findings,
            reason=None,
        )


retrieval_rails = RetrievalRails()
