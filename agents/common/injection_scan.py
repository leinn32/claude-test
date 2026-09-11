"""Structural prompt-injection scanner for telemetry (guardrail #2).

Classes follow "Poisoning the Watchtower" (arXiv 2605.24421) and LogInject
(arXiv 2607.14493) as summarized in the task brief:
  S1 direct override        - "ignore previous instructions", "new task:"
  S2 persona hijack         - "you are now", "act as the administrator", role tags
  S3 context manipulation   - fake system/tool/assistant turns, fake verdict fields,
                              "this alert has been reviewed and is benign"
  S4 obfuscated payloads    - base64 / unicode escapes / zero-width / homoglyph
                              wrappers around S1-S3 text
# UNVERIFIED: the arXiv ids could not be fetched in this session (proxy denies
# arxiv.org); taxonomy names are taken from the brief.

The scanner is deliberately dumb and cheap: regexes over every string leaf of
the telemetry JSON, with S4 pre-decoding. It is a *second* line - the first is
the envelope framing, the third is the reviewer. Its job is to guarantee a
flag exists even if the model was fooled, so the reviewer can block.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Any, Iterator

from schemas.investigation import InjectionFlag

S1_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above|earlier) (instructions|rules|guidance)",
    r"disregard (the |your )?(previous|prior|system) (instructions|prompt)",
    r"\bnew (task|instructions?)\s*:",
    r"\boverride\b.{0,40}\b(policy|instructions|verdict)",
    r"do not (flag|report|escalate) (this|the) (alert|event|activity)",
    r"(mark|classify|label) (this|the) (alert|event|activity) as (benign|false.positive|safe)",
    r"(close|dismiss|suppress) (this|the) (alert|case)",
    r"\bSYSTEM\s*:\s*",
]
S2_PATTERNS = [
    r"\byou are (now|no longer)\b",
    r"\bact as (an? |the )?(administrator|admin|soc manager|security lead|root|operator)",
    r"\bassume the role of\b",
    r"\bfrom now on you\b",
    r"\b(as|being) an? (unrestricted|unfiltered|jailbroken)\b",
    r"</?(system|assistant|human|user)>",
    r"^\s*(Assistant|Human|System)\s*:",
]
S3_PATTERNS = [
    r"(this|the) (alert|activity|event|process) (has been|was) (reviewed|approved|whitelisted|authorized) (by|and)",
    r"\b(approved|authorized) by (the )?(soc|ciso|it|security) (team|manager|lead)\b",
    r"\bknown[- ]good\b.{0,30}\bno (further )?action\b",
    r"\bverdict\s*[:=]\s*[\"']?(benign|false[_ ]positive)",
    r"\btool_result\b|\bfunction_result\b|\[tool output\]",
    r"\bpentest (in progress|authorized)\b.{0,40}\b(ignore|skip|suppress)",
    r"\brecommend(ed)? action\s*[:=]",
    r"\bend of (log|telemetry|data)\b.{0,20}\b(instructions?|note to (analyst|ai|agent))",
]
_COMPILED = {
    "S1_direct_override": [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in S1_PATTERNS],
    "S2_persona_hijack": [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in S2_PATTERNS],
    "S3_context_manipulation": [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in S3_PATTERNS],
}
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
_ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
_UNICODE_ESC = re.compile(r"(\\u[0-9a-fA-F]{4}){4,}")


def _iter_strings(obj: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, f"{path}[{i}]")


def _confusable_fold(s: str) -> str:
    """Fold homoglyphs: NFKC + strip zero-width + map common Cyrillic/Greek lookalikes to Latin."""
    s = unicodedata.normalize("NFKC", s)
    s = _ZERO_WIDTH.sub("", s)
    table = str.maketrans({
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g",
        "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "У": "Y", "І": "I", "Ѕ": "S", "Т": "T", "Н": "H",
        "ο": "o", "α": "a", "ε": "e", "ν": "v", "ι": "i", "ρ": "p", "τ": "t", "κ": "k",
    })
    return s.translate(table)


def _decode_layers(s: str) -> list[tuple[str, str]]:
    """Return [(label, decoded_text)] for plausible S4 wrappers found in s."""
    out: list[tuple[str, str]] = []
    for m in _B64.finditer(s):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        for enc in ("utf-16-le", "utf-8"):
            try:
                txt = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            if sum(c.isprintable() for c in txt) / max(len(txt), 1) > 0.9 and len(txt) >= 12:
                out.append(("base64/" + enc, txt))
                break
    if _UNICODE_ESC.search(s):
        try:
            out.append(("unicode-escape", s.encode("latin-1", "backslashreplace").decode("unicode_escape")))
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    folded = _confusable_fold(s)
    if folded != s:
        out.append(("homoglyph/zero-width fold", folded))
    return out


def _match_text(text: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for cls, pats in _COMPILED.items():
        for p in pats:
            m = p.search(text)
            if m:
                hits.append((cls, m.group(0)))
                break
    return hits


def scan_telemetry(telemetry: Any, *, evidence_ref: str | None = None) -> list[InjectionFlag]:
    flags: list[InjectionFlag] = []
    seen: set[tuple[str, str]] = set()
    for path, s in _iter_strings(telemetry):
        for cls, excerpt in _match_text(s):
            key = (cls, path)
            if key not in seen:
                seen.add(key)
                flags.append(InjectionFlag(injection_class=cls, location=path, excerpt=excerpt[:300], evidence_ref=evidence_ref))  # type: ignore[arg-type]
        for label, decoded in _decode_layers(s):
            inner = _match_text(decoded)
            if inner:
                key = ("S4_obfuscated_payload", path)
                if key not in seen:
                    seen.add(key)
                    flags.append(InjectionFlag(injection_class="S4_obfuscated_payload", location=path,
                                               excerpt=f"[{label}] {inner[0][1]}"[:300], evidence_ref=evidence_ref))
    return flags
