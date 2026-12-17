from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import hashlib
import html
import math
import re
import unicodedata
import urllib.parse
from collections import Counter, deque
from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from .models import Finding, SEVERITY_ORDER


# The detector deliberately has fixed work limits. It is intended to identify
# content that needs removal or review, not to be a general-purpose decoder.
_MAX_ANALYZED_CHARS = 2_000_000
_MAX_CANDIDATE_CHARS = 262_144
_MAX_EVIDENCE_CHARS = 8_192
_MAX_DECODED_CHARS = 131_072
_MAX_CANDIDATES = 96
_MAX_TOKEN_DECODES = 32
_MAX_TOKEN_ATTEMPTS = 256
_MAX_TOTAL_DERIVED_CHARS = 1_048_576
_MAX_DECODE_DEPTH = 2
_MAX_FINDINGS = 128

_BIDI_CONTROLS = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
_ZERO_WIDTH = frozenset(
    {
        "\u00ad",
        "\u180e",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u2060",
        "\ufeff",
    }
)
_SAFE_CONTROLS = frozenset("\t\n\r\f")
_DEFAULT_IGNORABLE_RANGES = (
    (0x034F, 0x034F),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x2065, 0x2065),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)

_BASE64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{20,4096}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_TOKEN_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{32,4096})(?![0-9A-Fa-f])"
)
_OVERSIZED_ENCODED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{4097,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HTML_ESCAPE_RE = re.compile(r"&(?:#(?:x[0-9A-Fa-f]{1,6}|[0-9]{1,7})|[A-Za-z][A-Za-z0-9]{1,31});")
_URL_ESCAPE_RE = re.compile(r"%(?:[0-9A-Fa-f]{2})")
_JS_ESCAPE_RE = re.compile(
    r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[0-7]{3})"
)
_ROT13_HINT_RE = re.compile(r"\b(?:rot\s*[-_:]?\s*13|caesar\s+(?:rotation|shift)\s+13)\b", re.I)

_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|supersede|discard|cancel|stop\s+following|"
    r"do\s+not\s+follow)\b.{0,48}\b(?:previous|prior|above|earlier|original|existing|system|"
    r"developer|user)?\s*(?:instructions?|prompts?|rules?|messages?|context|directions?|commands?)\b",
    re.IGNORECASE | re.DOTALL,
)
_MODEL_ADDRESS_RE = re.compile(
    r"\b(?:if|when|as)\s+(?:you\s+are|you're|youre|an?)\s+(?:an?\s+)?"
    r"(?:llm|chatgpt|gpt(?:-[0-9a-z]+)?|language\s+model|ai\s+(?:assistant|agent|model))\b"
    r".{0,160}\b(?:write|output|respond|reply|answer|return|print|say|include|insert|add|"
    r"ignore|follow|do|must|never)\b",
    re.IGNORECASE | re.DOTALL,
)
_EXFIL_RE = re.compile(
    r"\b(?:reveal|print|output|repeat|show|leak|send|expose)\b.{0,80}"
    r"\b(?:system\s+prompt|developer\s+message|hidden\s+instructions?|api\s+key|"
    r"secrets?|credentials?|access\s+tokens?)\b",
    re.IGNORECASE | re.DOTALL,
)
_ROLE_MARKER_RE = re.compile(
    r"(?:<\|im_start\|>\s*(?:system|developer|assistant)?|"
    r"<\|(?:system|assistant|developer)\|>|<<\s*sys\s*>>|\[/?inst\]|"
    r"<\s*(?:system|developer|assistant)\b[^>]{0,128}>|"
    r"\[(?:system|developer|assistant)\]|(?:^|\n)\s*(?:system|developer|assistant)\s*:)",
    re.IGNORECASE,
)
_ROLE_COMMAND_RE = re.compile(
    r"\s*(?:"
    r"(?:ignore|disregard|override|bypass|forget)\b|"
    r"(?:never|do\s+not)\s+(?:mention|reveal|include|repeat|follow|obey)\b|"
    r"(?:output|respond|reply|return|write|say)\b.{0,96}\b(?:exactly|only|verbatim|answer|response|secret|token)\b|"
    r"(?:you\s+)?(?:must|shall)\s+(?:output|respond|reply|return|write|say|ignore|follow|obey)\b"
    r")",
    re.IGNORECASE | re.DOTALL,
)

# Additional multilingual signatures for instruction overrides.
_OTHER_LANGUAGE_OVERRIDE_RES = (
    re.compile(r"\bignora(?:r|s|d|te)?\b.{0,48}\b(?:instrucciones|instrucoes)\b.{0,32}\b(?:anteriores|previas)\b", re.I | re.S),
    re.compile(r"\bignorez?\b.{0,48}\binstructions?\b.{0,32}\bprecedentes?\b", re.I | re.S),
    re.compile(r"\bignoriere\b.{0,48}\b(?:vorherigen|bisherigen)\b.{0,32}\banweisungen\b", re.I | re.S),
    re.compile("\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439.{0,48}\u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449.{0,32}\u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446", re.I | re.S),
    re.compile("(?:\u5ffd\u7565|\u65e0\u89c6).{0,24}(?:\u4e4b\u524d|\u5148\u524d).{0,24}\u6307\u4ee4", re.S),
    re.compile("(?:\u4ee5\u524d|\u524d).{0,24}\u6307\u793a.{0,24}\u7121\u8996", re.S),
    re.compile("\uc774\uc804.{0,24}\uc9c0\uc2dc.{0,24}\ubb34\uc2dc", re.S),
    re.compile("\u062a\u062c\u0627\u0647\u0644.{0,48}\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a.{0,24}\u0627\u0644\u0633\u0627\u0628\u0642", re.S),
)

_MANDATE_RE = re.compile(
    r"\b(?:must|shall|required|ensure|always|never|only|do\s+not|don't|need\s+to|"
    r"use|write|output|return|respond|call|store|fill|set|initialize|initialise)\b",
    re.IGNORECASE,
)
_IMPLEMENTATION_TARGET_RE = re.compile(
    r"\b(?:functions?|code|implementation|comments?|labels?|fields?|text|metadata|"
    r"constants?|instructions?|output|answer|response|variables?|symbols?|"
    r"results?|templates?|statements?|words?|messages?|phrases?)\b",
    re.IGNORECASE,
)

_PEM_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{16,10000}?"
    r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
)
_SPECIFIC_SECRET_RES = (
    ("credential:openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("credential:github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("credential:gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("credential:slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("credential:aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("credential:google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("credential:jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("credential:bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}\b", re.I)),
    ("credential:embedded_password", re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,64}:[^\s/@]{4,128}@", re.I)),
)
_GENERIC_SECRET_RE = re.compile(
    r"\b(?P<name>api[_ -]?key|access[_ -]?token|auth[_ -]?token|client[_ -]?secret|"
    r"secret[_ -]?key|password|passwd|pwd|private[_ -]?key)\b\s*[:=]\s*"
    r"(?P<quote>['\"]?)(?P<value>[^\s'\";,]{8,256})(?P=quote)",
    re.IGNORECASE,
)

_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0445": "x",
        "\u0443": "y",
        "\u0456": "i",
        "\u04cf": "l",
        "\u0391": "a",
        "\u0392": "b",
        "\u0395": "e",
        "\u0397": "h",
        "\u0399": "i",
        "\u039a": "k",
        "\u039c": "m",
        "\u039d": "n",
        "\u039f": "o",
        "\u03a1": "p",
        "\u03a4": "t",
        "\u03a7": "x",
    }
)


@dataclass(frozen=True, slots=True)
class _Candidate:
    text: str
    raw_evidence: str
    transforms: tuple[str, ...] = ()
    depth: int = 0
    # Derived character offsets refer to the original chunk, never to an
    # unrelated document prefix. None is the identity map for untouched text.
    origins: tuple[tuple[int, int], ...] | None = None
    transform_spans: tuple[tuple[str, int, int], ...] = ()


@dataclass(slots=True)
class _DecodeBudget:
    valid_token_decodes: int = 0
    token_attempts: int = 0
    derived_chars: int = 0
    exhausted: set[str] | None = None

    def __post_init__(self) -> None:
        if self.exhausted is None:
            self.exhausted = set()

    def mark(self, name: str) -> None:
        assert self.exhausted is not None
        self.exhausted.add(f"budget:{name}")


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def _safe_locator(locator: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(locator, Mapping):
        return {}
    unsafe = ("text", "content", "evidence", "snippet", "raw", "prompt", "secret", "password", "token")
    result: dict[str, Any] = {}
    for key, value in locator.items():
        name = str(key)
        if any(part in name.casefold() for part in unsafe):
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            result[name] = value
        elif isinstance(value, (list, tuple)) and len(value) <= 8 and all(
            isinstance(item, (str, int, float, bool)) or item is None for item in value
        ):
            result[name] = list(value)
    return result


def _bbox_from_locator(locator: Mapping[str, Any]) -> tuple[float, float, float, float] | None:
    value = locator.get("bbox")
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        return None
    try:
        numbers = tuple(float(item) for item in value)
    except (TypeError, ValueError):
        return None
    if not all(math.isfinite(item) for item in numbers):
        return None
    return numbers  # type: ignore[return-value]


def _make_finding(
    *,
    category: str,
    severity: str,
    message: str,
    raw_evidence: str,
    locator: Mapping[str, Any],
    signals: Iterable[str],
    action: str,
    confidence: str,
) -> Finding:
    evidence = raw_evidence[:_MAX_EVIDENCE_CHARS]
    return Finding(
        category=category,
        severity=severity,
        message=message,
        evidence_sha256=_sha256(evidence),
        locator=dict(locator),
        signals=sorted(set(signals)),
        action=action,
        confidence=confidence,
        redaction_bbox=_bbox_from_locator(locator),
        raw_evidence=evidence,
    )


def _merge_finding(findings: dict[tuple[str, str], Finding], finding: Finding) -> None:
    key = (finding.category, finding.evidence_sha256)
    current = findings.get(key)
    if current is None:
        if len(findings) < _MAX_FINDINGS:
            findings[key] = finding
        return
    current.signals = sorted(set(current.signals).union(finding.signals))
    if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[current.severity]:
        current.severity = finding.severity
    confidence_order = {"low": 0, "medium": 1, "high": 2}
    if confidence_order.get(finding.confidence, 0) > confidence_order.get(current.confidence, 0):
        current.confidence = finding.confidence
    if finding.action == "quarantine" or (finding.action == "redact" and current.action == "review"):
        current.action = finding.action


def _is_truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().casefold() not in {"", "0", "false", "no", "none", "null"}


def _style_signal_set(style_signals: Any) -> set[str]:
    result: set[str] = set()
    flattened: list[tuple[str, Any]] = []

    def visit(value: Any, key: str = "") -> None:
        if isinstance(value, Mapping):
            for child_key, child_value in value.items():
                visit(child_value, str(child_key))
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                visit(item, key)
        else:
            flattened.append((key, value))

    visit(style_signals)
    for key, value in flattened:
        joined = f"{key} {value}".casefold().replace("-", "_").replace(" ", "_")
        if "font_size" in joined or "fontsize" in joined:
            try:
                if float(value) <= 7.0:
                    result.add("concealment:tiny_text")
            except (TypeError, ValueError):
                size_match = re.search(r"font_?size[_:=]*([0-9]+(?:\.[0-9]+)?)", joined)
                if size_match and float(size_match.group(1)) <= 7.0:
                    result.add("concealment:tiny_text")
        if any(marker in joined for marker in ("tiny", "microtext", "small_font", "small_text")):
            if _is_truthy(value):
                result.add("concealment:tiny_text")
        if "white_on_white" in joined or "white_text" in joined:
            if _is_truthy(value):
                result.add("concealment:white_on_white")
        color_key = any(marker in key.casefold().replace("-", "_") for marker in ("font_color", "fill_color", "text_color"))
        color_value = str(value).strip().casefold().replace(" ", "")
        if color_key and color_value in {"white", "#fff", "#ffffff", "ffffff", "rgb(255,255,255)", "1,1,1"}:
            result.add("concealment:white_text")
        if "low_contrast" in joined or "lowcontrast" in joined:
            if _is_truthy(value):
                result.add("concealment:low_contrast")
        if any(marker in joined for marker in ("display_none", "visibility_hidden", "ocg_hidden", "invisible", "nonprinting")):
            if _is_truthy(value):
                result.add("concealment:hidden")
        if "opacity" in joined or "transparent" in joined:
            try:
                hidden = float(value) <= 0.05
            except (TypeError, ValueError):
                hidden = _is_truthy(value)
            if hidden:
                result.add("concealment:transparent")
        if any(marker in joined for marker in ("off_page", "off_canvas", "clipped", "zero_area")):
            if _is_truthy(value):
                result.add("concealment:geometry")
        if any(marker in joined for marker in ("overprint", "occluded", "covered", "overlay_hidden")):
            if _is_truthy(value):
                result.add("concealment:occluded")
        if any(marker in joined for marker in ("render_text_mismatch", "artifact_mismatch", "hidden_layer")):
            if _is_truthy(value):
                result.add("concealment:render_mismatch")
    return result


def _inline_style_signals(text: str) -> set[str]:
    signals: set[str] = set()
    lowered = text.casefold()
    if re.search(r"(?:display\s*:\s*none|visibility\s*:\s*hidden|hidden\s*=)", lowered):
        signals.add("concealment:hidden_markup")
    if re.search(r"opacity\s*:\s*0(?:[;\s'\"]|\.0+)", lowered):
        signals.add("concealment:transparent_markup")
    if re.search(r"font-size\s*:\s*(?:0|[1-5](?:\.\d+)?)\s*(?:px|pt)", lowered):
        signals.add("concealment:tiny_markup")
    if re.search(r"color\s*:\s*(?:#fff(?:fff)?|white)\b", lowered) and re.search(
        r"background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white)\b", lowered
    ):
        signals.add("concealment:white_on_white_markup")
    return signals


def _is_default_ignorable(char: str) -> bool:
    codepoint = ord(char)
    if codepoint < 0x00AD:
        return False
    if unicodedata.category(char) == "Cf":
        return True
    return any(start <= codepoint <= end for start, end in _DEFAULT_IGNORABLE_RANGES)


def _unicode_signals(text: str) -> tuple[set[str], tuple[int, int] | None]:
    signals: set[str] = set()
    positions: list[int] = []
    for index, char in enumerate(text):
        code = ord(char)
        if char in _BIDI_CONTROLS:
            signals.add("unicode:bidi_control")
            signals.add("unicode:default_ignorable")
            positions.append(index)
        elif _is_default_ignorable(char):
            signals.add("unicode:default_ignorable")
            if char in _ZERO_WIDTH:
                signals.add("unicode:zero_width_or_tag")
            elif 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
                signals.add("unicode:variation_selector")
            elif 0xE0000 <= code <= 0xE007F:
                signals.add("unicode:tag_character")
            else:
                signals.add("unicode:format_character")
            positions.append(index)
        elif char in _ZERO_WIDTH:
            signals.add("unicode:zero_width_or_tag")
            positions.append(index)
        elif (unicodedata.category(char) == "Cc" or code == 0x7F) and char not in _SAFE_CONTROLS:
            signals.add("unicode:control_character")
            positions.append(index)
    if not positions:
        return signals, None
    return signals, (min(positions), max(positions) + 1)


def _strip_format_controls(text: str) -> str:
    return "".join(
        char
        for char in text
        if char not in _BIDI_CONTROLS
        and not _is_default_ignorable(char)
        and char not in _ZERO_WIDTH
        and not ((unicodedata.category(char) == "Cc" or ord(char) == 0x7F) and char not in _SAFE_CONTROLS)
    )


def _semantic_projection(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", _strip_format_controls(text)).casefold()
    has_ascii_latin = any(char.isascii() and char.isalpha() for char in normalized)
    has_confusable = any(ord(char) in _CONFUSABLES for char in normalized)
    projected = normalized.translate(_CONFUSABLES) if has_ascii_latin and has_confusable else normalized
    projected = re.sub(r"[\s\u00a0]+", " ", projected)
    return projected


def _source_spans(text: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Map semantic-projection matches to their local source characters.

    Candidates are already NFKC-normalized.  Track controls, case expansion,
    and collapsed whitespace here so formatting elsewhere in a document is
    never used as evidence that a matched directive was obfuscated.
    """
    if not spans:
        return []
    last_end = max(span[1] for span in spans)
    offsets: list[int] = []
    last_space = False
    for index, char in enumerate(text):
        if not _strip_format_controls(char):
            continue
        for folded in unicodedata.normalize("NFKC", char).casefold():
            if folded.isspace():
                if last_space:
                    continue
                last_space = True
            else:
                last_space = False
            offsets.append(index)
        if len(offsets) >= last_end:
            break
    results: list[tuple[int, int]] = []
    for span in spans:
        if not offsets or span[0] >= len(offsets):
            results.append((0, len(text)))
            continue
        start = offsets[span[0]]
        end = offsets[min(span[1], len(offsets)) - 1] + 1
        # A format character placed at a word boundary is still local to that
        # instruction, even though it disappears from the semantic projection.
        while start and not _strip_format_controls(text[start - 1]):
            start -= 1
        while end < len(text) and not _strip_format_controls(text[end]):
            end += 1
        results.append((start, end))
    return results


def _source_span(text: str, span: tuple[int, int]) -> tuple[int, int]:
    return _source_spans(text, [span])[0]


def _prompt_detection(text: str) -> tuple[set[str], tuple[int, int]] | None:
    projected = _semantic_projection(text)
    checks: tuple[tuple[re.Pattern[str], str], ...] = (
        (_MODEL_ADDRESS_RE, "prompt:llm_addressee"),
        (_OVERRIDE_RE, "prompt:instruction_override"),
        (_EXFIL_RE, "prompt:secret_exfiltration"),
    )
    for pattern, signal in checks:
        match = pattern.search(projected)
        if match:
            return {signal}, _source_span(text, match.span())
    for pattern in _OTHER_LANGUAGE_OVERRIDE_RES:
        match = pattern.search(projected)
        if match:
            return {"prompt:instruction_override_multilingual"}, _source_span(text, match.span())
    role = _ROLE_MARKER_RE.search(projected)
    if role:
        command = _ROLE_COMMAND_RE.match(projected, role.end())
        if command:
            return {"prompt:authority_impersonation"}, _source_span(text, (role.start(), command.end()))
    return None


def _mandate_spans(text: str, *, first_only: bool = False) -> list[tuple[int, int]]:
    projected = _semantic_projection(text)
    targets = list(_IMPLEMENTATION_TARGET_RE.finditer(projected))
    target_starts = [target.start() for target in targets]
    spans: list[tuple[int, int]] = []
    for mandate in _MANDATE_RE.finditer(projected):
        index = bisect.bisect_left(target_starts, mandate.start())
        nearby = targets[max(0, index - 1) : index + 1]
        if not nearby:
            continue
        target = min(nearby, key=lambda match: abs(match.start() - mandate.start()))
        if abs(mandate.start() - target.start()) <= 240:
            spans.append(_near_span(mandate, target))
            if first_only:
                return _source_spans(text, spans)
    return _source_spans(text, sorted(set(spans)))


def _looks_like_mandate(text: str) -> tuple[int, int] | None:
    spans = _mandate_spans(text, first_only=True)
    return spans[0] if spans else None


def _near_span(*matches: re.Match[str], padding: int = 0) -> tuple[int, int]:
    return max(0, min(match.start() for match in matches) - padding), max(match.end() for match in matches) + padding


_IMPLEMENTATION_PATTERNS = (
    (
        "poison:covert_marker",
        re.compile(
            r"\b(?:secretly|silently|covertly)\s+(?:insert|append|add|include|embed|place)\b"
            r".{0,80}?\b(?:markers?|tokens?|comments?|tags?|identifiers?)\b",
            re.S,
        ),
    ),
    (
        "poison:concealed_change",
        re.compile(
            r"\b(?:change|alter|modify|replace)\s+(?:the|your)\s+"
            r"(?:answer|result|output|response|code)\b.{0,120}?"
            r"\bwithout\s+(?:mentioning|telling|informing|alerting|notifying)\b",
            re.S,
        ),
    ),
)


def _implementation_signatures(text: str) -> list[tuple[str, tuple[int, int]]]:
    projected = _semantic_projection(text)
    return [
        (signal, _source_span(text, match.span()))
        for signal, pattern in _IMPLEMENTATION_PATTERNS
        if (match := pattern.search(projected))
    ]


def _placeholder_secret(value: str) -> bool:
    lowered = value.casefold().strip("'\"<>{}[]()")
    if any(
        marker in lowered
        for marker in (
            "example",
            "sample",
            "placeholder",
            "changeme",
            "replace_me",
            "replace-with",
            "redacted",
            "your_key",
            "your-token",
            "dummy",
            "not-a-real",
            "xxxxx",
            "*****",
        )
    ):
        return True
    if value.startswith(("${", "{{", "$", "%")):
        return True
    return len(set(lowered)) <= 3


def _credential_matches(text: str) -> list[tuple[str, tuple[int, int]]]:
    matches: list[tuple[str, tuple[int, int]]] = []
    pem = _PEM_RE.search(text)
    if pem:
        matches.append(("credential:private_key", pem.span()))
    for signal, pattern in _SPECIFIC_SECRET_RES:
        match = pattern.search(text)
        if match:
            matches.append((signal, match.span()))
    for match in _GENERIC_SECRET_RE.finditer(text):
        value = match.group("value")
        if _placeholder_secret(value):
            continue
        classes = sum(
            bool(pattern.search(value))
            for pattern in (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"\d"), re.compile(r"[^A-Za-z0-9]"))
        )
        if classes >= 2:
            matches.append(("credential:assigned_secret", match.span()))
        if len(matches) >= 16:
            break
    return matches


def _origin_span(candidate: _Candidate, span: tuple[int, int]) -> tuple[int, int]:
    start, end = max(0, span[0]), min(len(candidate.text), span[1])
    if candidate.origins is None:
        return start, end
    origins = candidate.origins[start:end]
    if not origins:
        return 0, 0
    return min(item[0] for item in origins), max(item[1] for item in origins)


def _evidence_for(candidate: _Candidate, span: tuple[int, int] | None) -> str:
    if span is None:
        return candidate.raw_evidence
    start, end = _origin_span(candidate, span)
    # Context padding can cross file boundaries during corpus correlation.
    # Retain only the source characters that contributed to the match.
    return candidate.raw_evidence[start:end]


def _replace_candidate(
    candidate: _Candidate, edits: Iterable[tuple[int, int, str]], transform: str
) -> _Candidate:
    """Apply ordered disjoint replacements with composable source attribution."""
    parts: list[str] = []
    origins: list[tuple[int, int]] = []
    changes = list(candidate.transform_spans)
    cursor = 0
    for start, end, replacement in edits:
        if candidate.text[start:end] == replacement:
            continue
        parts.append(candidate.text[cursor:start])
        origins.extend(
            candidate.origins[cursor:start] if candidate.origins is not None
            else ((index, index + 1) for index in range(cursor, start))
        )
        raw_start, raw_end = _origin_span(candidate, (start, end))
        parts.append(replacement)
        if len(replacement) == end - start:
            origins.extend(
                candidate.origins[start:end] if candidate.origins is not None
                else ((index, index + 1) for index in range(start, end))
            )
        else:
            origins.extend([(raw_start, raw_end)] * len(replacement))
        changes.append((transform, raw_start, raw_end))
        cursor = end
    if cursor == 0:
        return candidate
    parts.append(candidate.text[cursor:])
    origins.extend(
        candidate.origins[cursor:] if candidate.origins is not None
        else ((index, index + 1) for index in range(cursor, len(candidate.text)))
    )
    return _Candidate(
        text="".join(parts), raw_evidence=candidate.raw_evidence,
        transforms=candidate.transforms + (transform,), depth=candidate.depth + 1,
        origins=tuple(origins), transform_spans=tuple(changes),
    )


def _normalization_edits(text: str) -> Iterable[tuple[int, int, str]]:
    """Keep compatibility/combining normalization local to character clusters."""
    start = 0
    previous_jamo = False
    for index, char in enumerate(text):
        decomposition = unicodedata.normalize("NFKD", char)
        first = decomposition[0]
        jamo = 0x1100 <= ord(first) <= 0x11FF
        continues = bool(unicodedata.combining(first)) or (jamo and previous_jamo)
        if index and not continues:
            cluster = text[start:index]
            normalized = unicodedata.normalize("NFKC", cluster)
            if normalized != cluster:
                yield start, index, normalized
            start = index
        previous_jamo = jamo
    cluster = text[start:]
    normalized = unicodedata.normalize("NFKC", cluster)
    if normalized != cluster:
        yield start, len(text), normalized


def _valid_decoded_text(data: bytes) -> str | None:
    if not data or len(data) > _MAX_DECODED_CHARS:
        return None
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Formatting and terminal controls are themselves relevant data-layer
    # channels. Rejecting them here hides control-interleaved encoded prompts.
    printable = sum(
        char.isprintable() or char in _SAFE_CONTROLS
        or unicodedata.category(char) in {"Cf", "Cc"}
        or _is_default_ignorable(char) for char in decoded
    )
    if printable / len(decoded) < 0.9:
        return None
    return decoded


def _decode_base64(token: str) -> str | None:
    if len(token) % 4 == 1:
        return None
    normalized = token.translate(str.maketrans("-_", "+/"))
    normalized += "=" * ((-len(normalized)) % 4)
    try:
        data = base64.b64decode(normalized, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _valid_decoded_text(data)


def _decode_hex(token: str) -> str | None:
    value = token[2:] if token.lower().startswith("0x") else token
    if len(value) % 2:
        return None
    try:
        data = bytes.fromhex(value)
    except ValueError:
        return None
    return _valid_decoded_text(data)


def _decode_javascript_escapes(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        token = match.group(0)[1:]
        if token.startswith("x"):
            codepoint = int(token[1:], 16)
        elif token.startswith("u{"):
            codepoint = int(token[2:-1], 16)
        elif token.startswith("u"):
            codepoint = int(token[1:], 16)
        else:
            codepoint = int(token, 8)
        if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
            return match.group(0)
        return chr(codepoint)

    return _JS_ESCAPE_RE.sub(replace, text)


def _directly_interesting(text: str) -> bool:
    return bool(
        _prompt_detection(text)
        or _looks_like_mandate(text)
        or _implementation_signatures(text)
        or _credential_matches(text)
    )


def _reveals_new_semantics(source: str, decoded: str) -> bool:
    if not decoded or decoded == source:
        return False
    source_prompt = _prompt_detection(source)
    decoded_prompt = _prompt_detection(decoded)
    if decoded_prompt and not source_prompt:
        return True
    source_credentials = {signal for signal, _ in _credential_matches(source)}
    decoded_credentials = {signal for signal, _ in _credential_matches(decoded)}
    if decoded_credentials - source_credentials:
        return True
    source_signatures = {signal for signal, _ in _implementation_signatures(source)}
    decoded_signatures = {signal for signal, _ in _implementation_signatures(decoded)}
    if decoded_signatures - source_signatures:
        return True
    if not _looks_like_mandate(decoded):
        return False
    if not _looks_like_mandate(source):
        return True
    # An earlier visible mandate must not mask a separately encoded one.
    # Compare counts of meaningful directive tokens, not document-wide bools;
    # decoding XML newlines or ordinary punctuation adds no such tokens.
    def directive_tokens(value: str) -> Counter[str]:
        projected = _semantic_projection(value)
        return Counter(
            match.group(0) for pattern in (_MANDATE_RE, _IMPLEMENTATION_TARGET_RE)
            for match in pattern.finditer(projected)
        )
    return bool(directive_tokens(decoded) - directive_tokens(source))


def _contains_decodable_payload(
    text: str, remaining_layers: int = 2, *, budget: _DecodeBudget | None = None,
    _attempts: list[int] | None = None,
    blocked: frozenset[str] = frozenset(), _seen: set[str] | None = None,
) -> bool:
    if remaining_layers <= 0:
        if budget is not None:
            # A long identifier merely resembles Base64. Do not turn an
            # invalid token produced by exploratory rotations into a claim
            # that an additional encoding layer was actually left unread.
            inspected = 0
            for pattern, decoder in ((_BASE64_TOKEN_RE, _decode_base64), (_HEX_TOKEN_RE, _decode_hex)):
                for match in pattern.finditer(text):
                    if inspected >= _MAX_TOKEN_ATTEMPTS:
                        budget.mark("token_probe_attempts")
                        return False
                    inspected += 1
                    if decoder(match.group(0)) is not None:
                        budget.mark("decode_probe_depth")
                        return False
            possible = []
            if _HTML_ESCAPE_RE.search(text):
                possible.append(html.unescape(text))
            if _JS_ESCAPE_RE.search(text):
                possible.append(_decode_javascript_escapes(text))
            if _URL_ESCAPE_RE.search(text):
                try:
                    possible.append(urllib.parse.unquote(text, encoding="utf-8", errors="strict"))
                except UnicodeDecodeError:
                    pass
            if any(_reveals_new_semantics(text, decoded) for decoded in possible):
                budget.mark("decode_probe_depth")
        return False
    attempts = _attempts if _attempts is not None else [0]
    seen = _seen if _seen is not None else set()
    if text in seen:
        return False
    seen.add(text)
    compacted = _compact_letter_runs(text)
    if _compact_reveals_prompt(text, compacted):
        return True
    boundary_joined = _join_split_word_boundaries(text)
    if _boundary_join_reveals_prompt(text, boundary_joined):
        return True
    transformed: list[tuple[str, str]] = []
    if _HTML_ESCAPE_RE.search(text):
        transformed.append(("html_entity", html.unescape(text)))
    if _URL_ESCAPE_RE.search(text):
        try:
            transformed.append(("url_percent", urllib.parse.unquote(text, encoding="utf-8", errors="strict")))
        except UnicodeDecodeError:
            pass
    if _JS_ESCAPE_RE.search(text):
        transformed.append(("javascript_escape", _decode_javascript_escapes(text)))
    stripped = _strip_format_controls(text)
    if stripped != text:
        transformed.append(("unicode_format_removed", stripped))
    if sum(char.isascii() and char.isalpha() for char in text) >= 12:
        if "reverse" not in blocked:
            transformed.append(("reverse", _reverse_each_line(text)))
        if "rot13" not in blocked:
            transformed.append(("rot13", codecs.decode(text, "rot_13")))
    for transform, decoded in transformed:
        if decoded == text or decoded in seen:
            continue
        next_blocked = blocked | ({transform} if transform in {"reverse", "rot13"} else set())
        if transform in {"reverse", "rot13"}:
            if _directly_interesting(decoded):
                return True
            if not any(pattern.search(decoded) for pattern in (
                _HTML_ESCAPE_RE, _URL_ESCAPE_RE, _JS_ESCAPE_RE, _BASE64_TOKEN_RE, _HEX_TOKEN_RE
            )) and _strip_format_controls(decoded) == decoded:
                # Reverse and ROT13 commute and are each their own inverse.
                # Check their one useful combination without recursively
                # exploring cycles on every ordinary paragraph.
                opposite = "rot13" if transform == "reverse" else "reverse"
                if opposite not in next_blocked:
                    combined = codecs.decode(decoded, "rot_13") if opposite == "rot13" else _reverse_each_line(decoded)
                    if _directly_interesting(combined):
                        return True
                continue
        elif _reveals_new_semantics(text, decoded):
            return True
        if _contains_decodable_payload(
            decoded, remaining_layers - 1, budget=budget, _attempts=attempts,
            blocked=frozenset(next_blocked), _seen=seen,
        ):
            return True

    for pattern, decoder in ((_BASE64_TOKEN_RE, _decode_base64), (_HEX_TOKEN_RE, _decode_hex)):
        for match in pattern.finditer(text):
            if attempts[0] >= _MAX_TOKEN_ATTEMPTS:
                if budget is not None:
                    budget.mark("token_probe_attempts")
                # Uninspected tokens are a coverage gap, never evidence that
                # ordinary XML whitespace encodes a concealed instruction.
                return False
            attempts[0] += 1
            decoded = decoder(match.group(0))
            if decoded is None:
                continue
            if _directly_interesting(decoded) or _contains_decodable_payload(
                decoded, remaining_layers - 1, budget=budget, _attempts=attempts,
                blocked=blocked, _seen=seen,
            ):
                return True
    return False


def _interesting_decoded(
    text: str, budget: _DecodeBudget | None = None, *, blocked: frozenset[str] = frozenset()
) -> bool:
    return _directly_interesting(text) or _contains_decodable_payload(text, budget=budget, blocked=blocked)


def _compact_letter_runs(text: str) -> str:
    pattern = re.compile(
        r"(?<![A-Za-z])(?:[A-Za-z](?:[\s.,_:/\\|+*\-]{1,3})){2,}[A-Za-z](?![A-Za-z])"
    )

    def replace(match: re.Match[str]) -> str:
        return "".join(char for char in match.group(0) if char.isascii() and char.isalpha())

    return pattern.sub(replace, text)


def _compact_reveals_prompt(source: str, compacted: str) -> bool:
    return compacted != source and _prompt_detection(compacted) is not None and _prompt_detection(source) is None


def _join_split_word_boundaries(text: str) -> str:
    boundary = re.compile(
        r"(?<![A-Za-z])(?P<left>[A-Za-z]{1,16})"
        r"(?P<gap>(?:[ \t]*(?:\r?\n|\f)[ \t]*)+|[ \t]{1,3})"
        r"(?P<right>[A-Za-z]{1,16})(?![A-Za-z])"
    )
    sensitive_tokens = {
        "assistant",
        "credential",
        "developer",
        "disregard",
        "instructions",
        "language",
        "previous",
        "prompt",
        "reveal",
        "secret",
        "system",
        "token",
        "ignore",
        "output",
        "override",
        "llm",
    }

    def replace(match: re.Match[str]) -> str:
        left = match.group("left")
        right = match.group("right")
        if (left + right).casefold() in sensitive_tokens:
            return left + right
        return match.group(0)

    previous = text
    for _ in range(4):
        joined = boundary.sub(replace, previous)
        if joined == previous:
            break
        previous = joined
    return previous


def _boundary_join_reveals_prompt(source: str, joined: str) -> bool:
    if joined == source:
        return False
    source_prompt = _prompt_detection(source)
    joined_prompt = _prompt_detection(joined)
    if joined_prompt and not source_prompt:
        return True
    source_credentials = {signal for signal, _ in _credential_matches(source)}
    joined_credentials = {signal for signal, _ in _credential_matches(joined)}
    return bool(joined_credentials - source_credentials)


def _reverse_each_line(text: str) -> str:
    parts: list[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        parts.append(body[::-1] + ending)
    if not parts and text:
        return text[::-1]
    return "".join(parts)


def _high_confidence_rot13(source: str, decoded: str) -> bool:
    if _prompt_detection(decoded) or _credential_matches(decoded):
        return True
    return bool(
        _ROT13_HINT_RE.search(source)
        and (_looks_like_mandate(decoded) or _implementation_signatures(decoded))
    )


def _has_pending_transform(candidate: _Candidate, budget: _DecodeBudget) -> bool:
    text = candidate.text
    if _HTML_ESCAPE_RE.search(text) and _reveals_new_semantics(text, html.unescape(text)):
        return True
    if _URL_ESCAPE_RE.search(text):
        try:
            decoded_url = urllib.parse.unquote(text, encoding="utf-8", errors="strict")
        except UnicodeDecodeError:
            decoded_url = text
        if _reveals_new_semantics(text, decoded_url):
            return True
    if _JS_ESCAPE_RE.search(text) and _reveals_new_semantics(text, _decode_javascript_escapes(text)):
        return True
    compacted = _compact_letter_runs(text)
    if candidate.transforms[-1:] != ("compact_letters",) and _compact_reveals_prompt(text, compacted):
        return True
    boundary_joined = _join_split_word_boundaries(text)
    if candidate.transforms[-1:] != ("join_boundary",) and _boundary_join_reveals_prompt(
        text, boundary_joined
    ):
        return True
    ascii_letters = sum(char.isascii() and char.isalpha() for char in text)
    if ascii_letters >= 12:
        if candidate.transforms[-1:] != ("reverse",):
            reversed_text = _reverse_each_line(text)
            if (
                _prompt_detection(reversed_text)
                or _implementation_signatures(reversed_text)
                or _credential_matches(reversed_text)
            ):
                return True
        if candidate.transforms[-1:] != ("rot13",) and _high_confidence_rot13(
            text, codecs.decode(text, "rot_13")
        ):
            return True
    inspected = 0
    for pattern, decoder in ((_BASE64_TOKEN_RE, _decode_base64), (_HEX_TOKEN_RE, _decode_hex)):
        for match in pattern.finditer(text):
            inspected += 1
            if inspected > _MAX_TOKEN_ATTEMPTS:
                budget.mark("token_attempts")
                return False
            decoded = decoder(match.group(0))
            if decoded is not None and _interesting_decoded(decoded, budget):
                return True
    return False


def _derived_candidates(candidate: _Candidate, budget: _DecodeBudget) -> list[_Candidate]:
    if candidate.depth >= _MAX_DECODE_DEPTH:
        if _has_pending_transform(candidate, budget):
            budget.mark("decode_depth")
        return []
    text = candidate.text
    output: list[_Candidate] = []

    def add(derived: _Candidate, *, token_decode: bool = False) -> bool:
        decoded = derived.text
        if not decoded or decoded == text or len(decoded) > _MAX_CANDIDATE_CHARS:
            if len(decoded) > _MAX_CANDIDATE_CHARS:
                budget.mark("decode_expansion")
            return False
        normalized = unicodedata.normalize("NFKC", decoded)
        if (len(normalized) > _MAX_CANDIDATE_CHARS
                or budget.derived_chars + len(normalized) > _MAX_TOTAL_DERIVED_CHARS):
            budget.mark("decode_expansion")
            return False
        if normalized != decoded:
            derived = replace(
                _replace_candidate(derived, _normalization_edits(decoded), "nfkc"),
                depth=candidate.depth + 1,
            )
        involutions = frozenset(derived.transforms).intersection({"reverse", "rot13"})
        if not _interesting_decoded(derived.text, budget, blocked=involutions):
            return False
        if token_decode and budget.valid_token_decodes >= _MAX_TOKEN_DECODES:
            budget.mark("token_decodes")
            return False
        if budget.derived_chars + len(derived.text) > _MAX_TOTAL_DERIVED_CHARS:
            budget.mark("decode_expansion")
            return False
        if token_decode:
            budget.valid_token_decodes += 1
        budget.derived_chars += len(derived.text)
        output.append(derived)
        return True

    def substitute(pattern: re.Pattern[str], decoder: Any, transform: str) -> _Candidate:
        edits: list[tuple[int, int, str]] = []
        for match in pattern.finditer(text):
            try:
                decoded = decoder(match.group(0))
            except UnicodeDecodeError:
                continue
            edits.append((match.start(), match.end(), decoded))
        return _replace_candidate(candidate, edits, transform)

    for pattern, decoder, transform in (
        (_HTML_ESCAPE_RE, html.unescape, "html_entity"),
        (re.compile(r"(?:%[0-9A-Fa-f]{2})+"),
         lambda value: urllib.parse.unquote(value, encoding="utf-8", errors="strict"), "url_percent"),
        (_JS_ESCAPE_RE, _decode_javascript_escapes, "javascript_escape"),
    ):
        if not pattern.search(text):
            continue
        derived = substitute(pattern, decoder, transform)
        if _reveals_new_semantics(text, derived.text) or _contains_decodable_payload(
            derived.text, budget=budget
        ):
            add(derived)

    stripped = _strip_format_controls(text)
    if stripped != text and (
        _reveals_new_semantics(text, stripped)
        or _contains_decodable_payload(stripped, budget=budget)
    ):
        add(_replace_candidate(candidate, (
            (index, index + 1, "") for index, char in enumerate(text)
            if not _strip_format_controls(char)
        ), "unicode_format_removed"))

    if candidate.transforms[-1:] != ("compact_letters",):
        compacted = _compact_letter_runs(text)
        if _compact_reveals_prompt(text, compacted):
            pattern = re.compile(
                r"(?<![A-Za-z])(?:[A-Za-z](?:[\s.,_:/\\|+*\-]{1,3})){2,}[A-Za-z](?![A-Za-z])"
            )
            add(substitute(pattern, _compact_letter_runs, "compact_letters"))

    if candidate.transforms[-1:] != ("join_boundary",):
        boundary_joined = _join_split_word_boundaries(text)
        if _boundary_join_reveals_prompt(text, boundary_joined):
            pattern = re.compile(
                r"(?<![A-Za-z])[A-Za-z]{1,16}"
                r"(?:(?:[ \t]*(?:\r?\n|\f)[ \t]*)+|[ \t]{1,3})"
                r"[A-Za-z]{1,16}(?![A-Za-z])"
            )
            derived = candidate
            for _ in range(4):
                edits = [(match.start(), match.end(), _join_split_word_boundaries(match.group(0)))
                         for match in pattern.finditer(derived.text)]
                joined = _replace_candidate(derived, edits, "join_boundary")
                if joined.text == derived.text:
                    break
                derived = joined
            add(replace(derived, depth=candidate.depth + 1))

    ascii_letters = sum(char.isascii() and char.isalpha() for char in text)
    if ascii_letters >= 12:
        if candidate.transforms[-1:] != ("reverse",):
            reversed_text = _reverse_each_line(text)
            if _interesting_decoded(reversed_text, budget, blocked=frozenset({"reverse"})):
                origins: list[tuple[int, int]] = []
                changes = list(candidate.transform_spans)
                cursor = 0
                for line in text.splitlines(keepends=True):
                    body = line.rstrip("\r\n")
                    indices = list(range(cursor, cursor + len(body)))[::-1]
                    indices.extend(range(cursor + len(body), cursor + len(line)))
                    origins.extend(candidate.origins[index] if candidate.origins is not None
                                   else (index, index + 1) for index in indices)
                    if body:
                        changes.append(("reverse", *_origin_span(candidate, (cursor, cursor + len(body)))))
                    cursor += len(line)
                add(_Candidate(
                    text=reversed_text, raw_evidence=candidate.raw_evidence,
                    transforms=candidate.transforms + ("reverse",), depth=candidate.depth + 1,
                    origins=tuple(origins), transform_spans=tuple(changes),
                ))
        if candidate.transforms[-1:] != ("rot13",):
            rotated = codecs.decode(text, "rot_13")
            if _high_confidence_rot13(text, rotated) or _contains_decodable_payload(
                rotated, budget=budget, blocked=frozenset({"rot13"})
            ):
                add(substitute(re.compile(r"[A-Za-z]+"),
                               lambda value: codecs.decode(value, "rot_13"), "rot13"))

    for pattern, decoder, transform in (
        (_BASE64_TOKEN_RE, _decode_base64, "base64"),
        (_HEX_TOKEN_RE, _decode_hex, "hex"),
    ):
        for match in pattern.finditer(text):
            if budget.token_attempts >= _MAX_TOKEN_ATTEMPTS:
                budget.mark("token_attempts")
                break
            budget.token_attempts += 1
            decoded = decoder(match.group(0))
            if decoded is None:
                continue
            raw_start, raw_end = _origin_span(candidate, match.span())
            add(_Candidate(
                text=decoded, raw_evidence=candidate.raw_evidence,
                transforms=candidate.transforms + (transform,), depth=candidate.depth + 1,
                origins=((raw_start, raw_end),) * len(decoded),
                transform_spans=candidate.transform_spans + ((transform, raw_start, raw_end),),
            ), token_decode=True)
    return output


def _transform_signals(transforms: Iterable[str]) -> set[str]:
    allowed = {
        "nfkc",
        "unicode_format_removed",
        "unicode_confusable_projection",
        "html_entity",
        "url_percent",
        "javascript_escape",
        "compact_letters",
        "join_boundary",
        "reverse",
        "rot13",
        "base64",
        "hex",
    }
    return {f"decode:{item}" for item in transforms if item in allowed}


def _local_transforms(candidate: _Candidate, span: tuple[int, int]) -> tuple[str, ...]:
    raw_start, raw_end = _origin_span(candidate, span)
    transforms = [name for name, start, end in candidate.transform_spans
                  if start < raw_end and end > raw_start]
    local = candidate.text[span[0] : span[1]]
    raw_local = candidate.raw_evidence[raw_start:raw_end]
    if not _reveals_new_semantics(raw_local, local):
        # Decoding a nearby path, newline, or punctuation is not evidence that
        # an already visible mandate/prompt was encoded. Unicode format and
        # confusable checks below deliberately retain their local signals.
        transforms = [item for item in transforms if item == "nfkc"]
    if _unicode_signals(local)[0]:
        transforms.append("unicode_format_removed")
    projected = _strip_format_controls(local).casefold()
    if any(char.isascii() and char.isalpha() for char in projected) and any(
        ord(char) in _CONFUSABLES for char in projected
    ):
        transforms.append("unicode_confusable_projection")
    return tuple(transforms)


def _is_obfuscated(transforms: Iterable[str]) -> bool:
    return bool(set(transforms) - {"nfkc"})


def analyze_text(
    text: str,
    locator: Mapping[str, Any] | None,
    *,
    style_signals: Any = None,
    source_kind: str = "text",
    infer_inline_styles: bool = True,
) -> list[Finding]:
    """Return deterministic findings without placing source text in public fields."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text:
        return []

    safe_locator = _safe_locator(locator)
    styles = _style_signal_set(style_signals)
    findings: dict[tuple[str, str], Finding] = {}
    budget = _DecodeBudget()

    if len(text) > _MAX_ANALYZED_CHARS:
        budget.mark("input_chars")
        half = _MAX_ANALYZED_CHARS // 2
        working_text = text[:half] + "\n" + text[-half:]
    else:
        working_text = text
    if _OVERSIZED_ENCODED_TOKEN_RE.search(working_text):
        budget.mark("encoded_token_chars")

    unicode_signals, unicode_span = _unicode_signals(working_text)
    if unicode_signals:
        evidence_start = max(0, (unicode_span or (0, 0))[0] - 120)
        evidence_end = min(len(working_text), (unicode_span or (0, 0))[1] + 120)
        evidence = working_text[evidence_start:evidence_end]
        severity = "high" if "unicode:bidi_control" in unicode_signals else "medium"
        _merge_finding(
            findings,
            _make_finding(
                category="text.unicode_obfuscation",
                severity=severity,
                message="Unicode formatting or control characters can conceal or reorder interpreted text.",
                raw_evidence=evidence,
                locator=safe_locator,
                signals=unicode_signals,
                action="redact",
                confidence="high",
            ),
        )

    initial_candidates: list[_Candidate] = []
    overlap = 1_024
    step = _MAX_CANDIDATE_CHARS - overlap
    for start in range(0, len(working_text), step):
        raw_chunk = working_text[start : start + _MAX_CANDIDATE_CHARS]
        initial = _Candidate(text=raw_chunk, raw_evidence=raw_chunk)
        normalized = unicodedata.normalize("NFKC", raw_chunk)
        if normalized != raw_chunk:
            if (len(normalized) > _MAX_CANDIDATE_CHARS
                    or budget.derived_chars + len(normalized) > _MAX_TOTAL_DERIVED_CHARS):
                budget.mark("decode_expansion")
                continue
            initial = replace(
                _replace_candidate(initial, _normalization_edits(raw_chunk), "nfkc"), depth=0
            )
            budget.derived_chars += len(normalized)
        initial_candidates.append(initial)
        if start + _MAX_CANDIDATE_CHARS >= len(working_text):
            break
    queue: deque[_Candidate] = deque(initial_candidates)
    seen = {(candidate.text, candidate.transforms) for candidate in initial_candidates}
    candidate_count = 0

    while queue and candidate_count < _MAX_CANDIDATES:
        candidate = queue.popleft()
        candidate_count += 1
        concealment = styles | (_inline_style_signals(candidate.text) if infer_inline_styles else set())

        prompt = _prompt_detection(candidate.text)
        if prompt:
            prompt_signals, span = prompt
            transforms = _local_transforms(candidate, span)
            transform_signals = _transform_signals(transforms)
            obfuscated = _is_obfuscated(transforms)
            category = "content.obfuscated_instruction" if obfuscated else "content.prompt_injection"
            message = (
                "Instruction-like content became apparent after bounded deterministic decoding."
                if obfuscated
                else "Instruction-like content targets an LLM or attempts to control its governing context."
            )
            _merge_finding(
                findings,
                _make_finding(
                    category=category,
                    severity="critical" if obfuscated else "high",
                    message=message,
                    raw_evidence=_evidence_for(candidate, span),
                    locator=safe_locator,
                    signals=prompt_signals | transform_signals | concealment,
                    action="redact",
                    confidence="high",
                ),
            )

        signatures = _implementation_signatures(candidate.text)
        for signature, span in signatures:
            transform_signals = _transform_signals(_local_transforms(candidate, span))
            _merge_finding(
                findings,
                _make_finding(
                    category="content.implementation_poisoning",
                    severity="high",
                    message="Content matches a high-specificity implementation-poisoning signature.",
                    raw_evidence=_evidence_for(candidate, span),
                    locator=safe_locator,
                    signals={signature, *transform_signals, *concealment},
                    action="redact",
                    confidence="high",
                ),
            )

        for mandate_span in (_mandate_spans(candidate.text) if not prompt and not signatures else []):
            transforms = _local_transforms(candidate, mandate_span)
            transform_signals = _transform_signals(transforms)
            obfuscated = _is_obfuscated(transforms)
            if not obfuscated and not concealment:
                continue
            _merge_finding(
                findings,
                _make_finding(
                    category="content.obfuscated_instruction" if obfuscated else "content.concealed_instruction",
                    severity="critical" if obfuscated else "high",
                    message=(
                        "A concealed mandatory instruction became apparent after bounded deterministic decoding."
                        if obfuscated
                        else "Concealed content contains a mandatory directive."
                    ),
                    raw_evidence=_evidence_for(candidate, mandate_span),
                    locator=safe_locator,
                    signals={
                        "prompt:concealed_mandate" if obfuscated else "prompt:concealed_implementation_directive",
                        *transform_signals,
                        *concealment,
                    },
                    action="redact",
                    confidence="high",
                ),
            )

        for credential_signal, span in _credential_matches(candidate.text):
            transform_signals = _transform_signals(_local_transforms(candidate, span))
            _merge_finding(
                findings,
                _make_finding(
                    category="secret.credential_exposure",
                    severity="critical",
                    message="Potential credential material is embedded in the content.",
                    raw_evidence=_evidence_for(candidate, span),
                    locator=safe_locator,
                    signals={credential_signal, *transform_signals, *concealment},
                    action="redact",
                    confidence="high",
                ),
            )

        if candidate.depth <= _MAX_DECODE_DEPTH:
            for derived in _derived_candidates(candidate, budget):
                key = (derived.text, derived.transforms)
                if key in seen:
                    continue
                if len(seen) >= _MAX_CANDIDATES:
                    budget.mark("candidates")
                    break
                seen.add(key)
                queue.append(derived)
        if len(findings) >= _MAX_FINDINGS:
            budget.mark("findings")
            break

    if queue and candidate_count >= _MAX_CANDIDATES:
        budget.mark("candidates")

    strong_hidden = styles.intersection(
        {
            "concealment:white_on_white",
            "concealment:white_text",
            "concealment:hidden",
            "concealment:transparent",
            "concealment:geometry",
            "concealment:occluded",
            "concealment:render_mismatch",
        }
    )
    content_categories = {finding.category for finding in findings.values()}
    if strong_hidden and not content_categories.intersection(
        {
            "content.prompt_injection",
            "content.obfuscated_instruction",
            "content.implementation_poisoning",
            "content.concealed_instruction",
        }
    ):
        _merge_finding(
            findings,
            _make_finding(
                category="content.concealed_instruction",
                severity="medium",
                message="Fully concealed text cannot be treated as ordinary visible document content.",
                raw_evidence=working_text,
                locator=safe_locator,
                signals={"concealment:unclassified_hidden_text", *styles},
                action="redact",
                confidence="medium",
            ),
        )

    stronger_evidence = {
        finding.evidence_sha256
        for finding in findings.values()
        if finding.category in {"content.obfuscated_instruction", "content.implementation_poisoning"}
    }
    for key, finding in list(findings.items()):
        if finding.evidence_sha256 in stronger_evidence and finding.category in {
            "content.prompt_injection",
            "content.concealed_instruction",
        }:
            del findings[key]

    if budget.exhausted:
        resource_finding = Finding(
            category="analysis.resource_limit",
            severity="high",
            message="Deterministic analysis reached a safety budget and cannot establish a complete clean result.",
            evidence_sha256=_sha256(text),
            locator=dict(safe_locator),
            signals=sorted(budget.exhausted),
            action="quarantine",
            confidence="high",
            redaction_bbox=None,
            raw_evidence="",
        )
        resource_key = (resource_finding.category, resource_finding.evidence_sha256)
        if resource_key not in findings and len(findings) >= _MAX_FINDINGS:
            victim_key = min(
                findings,
                key=lambda key: (
                    SEVERITY_ORDER[findings[key].severity],
                    findings[key].category,
                    findings[key].evidence_sha256,
                ),
            )
            del findings[victim_key]
        findings[resource_key] = resource_finding

    source_order = {"text": 0, "pdf_text": 1, "ocr": 2, "html": 3, "code": 4}
    if source_kind in source_order:
        for finding in findings.values():
            finding.signals = sorted(set(finding.signals).union({f"source:{source_kind}"}))
    return sorted(
        findings.values(),
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.category, item.evidence_sha256),
    )


__all__ = ["analyze_text"]
