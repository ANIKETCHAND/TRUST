"""
Colang (.co) Declarative Flow Parser & Runtime Evaluator (NeMo Guardrails Parity).
Supports Colang 1.0 (`define user`, `define bot`, `define flow`) and Colang 2.0
(`flow`, `user said`, `bot say`, `await`) declarative dialog & refusal specifications.
"""

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_FLOWS_PATH = Path(__file__).resolve().parent.parent / "data" / "default_flows.co"


@dataclass
class ColangFlowRule:
    name: str
    user_intents: List[str] = field(default_factory=list)
    bot_responses: List[str] = field(default_factory=list)
    actions: List[str] = field(default_factory=list)
    blocks: bool = False


@dataclass
class ColangProgram:
    user_utterances: Dict[str, List[str]] = field(default_factory=dict)
    bot_utterances: Dict[str, List[str]] = field(default_factory=dict)
    flows: List[ColangFlowRule] = field(default_factory=list)
    raw_source: str = ""

    def summary(self) -> Dict[str, Any]:
        return {
            "user_intents": list(self.user_utterances.keys()),
            "bot_responses": list(self.bot_utterances.keys()),
            "flows": [
                {
                    "name": f.name,
                    "user_intents": f.user_intents,
                    "bot_responses": f.bot_responses,
                    "actions": f.actions,
                    "blocks": f.blocks,
                }
                for f in self.flows
            ],
        }


def parse_colang(source: str) -> ColangProgram:
    """
    Parses a subset of NeMo Colang 1.0 & 2.0 syntax into executable dialog/refusal rules.
    """
    program = ColangProgram(raw_source=source or "")
    current_kind: Optional[str] = None
    current_name: Optional[str] = None
    current_flow: Optional[ColangFlowRule] = None

    def _flush_flow() -> None:
        nonlocal current_flow
        if current_flow is not None:
            program.flows.append(current_flow)
            current_flow = None

    for raw_line in (source or "").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        is_indented = raw_line[:1].isspace()

        # Colang 1.0 & 2.0 headers: define user X / define bot X / define flow X / flow X[:]
        if not is_indented:
            m_user = re.match(r"^define\s+(?:sub)?user\s+(.+)$", stripped, re.IGNORECASE)
            m_bot = re.match(r"^define\s+bot\s+(.+)$", stripped, re.IGNORECASE)
            m_flow1 = re.match(r"^define\s+(?:sub)?flow\s+(.+)$", stripped, re.IGNORECASE)
            m_flow2 = re.match(r"^flow\s+([A-Za-z0-9_ .:-]+?):?\s*$", stripped, re.IGNORECASE)

            if m_user:
                _flush_flow()
                current_kind = "user"
                current_name = m_user.group(1).strip().rstrip(":")
                program.user_utterances.setdefault(current_name, [])
                continue
            if m_bot:
                _flush_flow()
                current_kind = "bot"
                current_name = m_bot.group(1).strip().rstrip(":")
                program.bot_utterances.setdefault(current_name, [])
                continue
            if m_flow1 or m_flow2:
                _flush_flow()
                current_kind = "flow"
                current_name = (m_flow1 or m_flow2).group(1).strip().rstrip(":")
                current_flow = ColangFlowRule(name=current_name)
                continue

        # Body lines
        if current_kind == "user" and current_name is not None:
            utt = stripped.strip('"\'')
            if utt:
                program.user_utterances[current_name].append(utt)
        elif current_kind == "bot" and current_name is not None:
            utt = stripped.strip('"\'')
            if utt:
                program.bot_utterances[current_name].append(utt)
        elif current_kind == "flow" and current_flow is not None:
            low = stripped.lower()
            _refusal_kws = (
                "refuse", "cannot", "can't", "prohibit", "disallow",
                "deny", "block", "sorry", "not allowed", "violate", "restricted",
            )
            if low.startswith("user said "):
                intent = stripped[10:].strip().strip('"\'')
                current_flow.user_intents.append(intent)
            elif low.startswith("user "):
                intent = stripped[5:].strip().strip('"\'')
                current_flow.user_intents.append(intent)
            elif low.startswith("bot say "):
                resp = stripped[8:].strip().strip('"\'')
                current_flow.bot_responses.append(resp)
                if any(kw in resp.lower() for kw in _refusal_kws):
                    current_flow.blocks = True
            elif low.startswith("bot "):
                resp = stripped[4:].strip().strip('"\'')
                current_flow.bot_responses.append(resp)
                if any(kw in resp.lower() for kw in _refusal_kws):
                    current_flow.blocks = True
            elif low.startswith(("execute ", "await ")):
                act = stripped.split(None, 1)[1].strip()
                current_flow.actions.append(act)
            elif low in ("stop", "abort") or low.startswith(("stop ", "abort ")):
                current_flow.blocks = True

    _flush_flow()
    return program


def evaluate_colang_program(
    program: ColangProgram,
    user_text: str,
    similarity_threshold: float = 0.78,
) -> Dict[str, Any]:
    """
    Matches user_text against Colang user intents and executes matching blocking/canonical flows.
    """
    if not user_text or not program.flows:
        return {"matched_flow": None, "matched_intent": None, "blocked": False, "bot_response": None}

    norm_input = re.sub(r"\s+", " ", user_text.strip().lower())

    def _matches_utterance(utt: str) -> bool:
        norm_utt = re.sub(r"\s+", " ", utt.strip().lower())
        if not norm_utt:
            return False
        if len(norm_utt) < 12:
            if re.search(rf"(?<![a-z0-9]){re.escape(norm_utt)}(?![a-z0-9])", norm_input):
                return True
        elif norm_utt in norm_input:
            return True
        # Token / fuzzy match for longer phrases
        if len(norm_utt) >= 12:
            ratio = SequenceMatcher(None, norm_utt, norm_input[: max(len(norm_utt) * 2, 64)]).ratio()
            if ratio >= similarity_threshold:
                return True
        return False

    matched_intents: List[str] = []
    for intent_name, utterances in program.user_utterances.items():
        if any(_matches_utterance(u) for u in utterances):
            matched_intents.append(intent_name)

    for flow in program.flows:
        for intent in flow.user_intents:
            if intent in matched_intents or _matches_utterance(intent):
                bot_text = None
                if flow.bot_responses:
                    first_bot = flow.bot_responses[0]
                    bot_utts = program.bot_utterances.get(first_bot)
                    bot_text = bot_utts[0] if bot_utts else first_bot
                return {
                    "matched_flow": flow.name,
                    "matched_intent": intent,
                    "blocked": flow.blocks,
                    "bot_response": bot_text,
                    "actions": flow.actions,
                }

    if matched_intents:
        return {"matched_flow": None, "matched_intent": matched_intents[0], "blocked": False, "bot_response": None}

    return {"matched_flow": None, "matched_intent": None, "blocked": False, "bot_response": None}
