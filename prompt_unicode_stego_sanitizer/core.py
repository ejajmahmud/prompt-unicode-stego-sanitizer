"""Unicode steganography, bidi override, zero-width, and mixed-script homoglyph sanitizer."""
import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


ZERO_WIDTH_CODEPOINTS = {
    0x00AD,  # SOFT HYPHEN
    0x034F,  # COMBINING GRAPHEME JOINER
    0x061C,  # ARABIC LETTER MARK
    0x180E,  # MONGOLIAN VOWEL SEPARATOR
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x2060,  # WORD JOINER
    0x2061,  # FUNCTION APPLICATION
    0x2062,  # INVISIBLE TIMES
    0x2063,  # INVISIBLE SEPARATOR
    0x2064,  # INVISIBLE PLUS
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
}

BIDI_CODEPOINTS = {
    0x200E,  # LEFT-TO-RIGHT MARK
    0x200F,  # RIGHT-TO-LEFT MARK
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
}

CONFUSABLE_TO_LATIN: Dict[str, str] = {
    # Cyrillic confusables
    "\u0430": "a", "\u0410": "A",
    "\u0412": "B",
    "\u0441": "c", "\u0421": "C",
    "\u0435": "e", "\u0415": "E",
    "\u041d": "H",
    "\u0456": "i", "\u0406": "I",
    "\u0458": "j", "\u0408": "J",
    "\u043a": "k", "\u041a": "K",
    "\u041c": "M",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0455": "s", "\u0405": "S",
    "\u0422": "T",
    "\u0443": "y",
    "\u0445": "x", "\u0425": "X",
    # Greek confusables
    "\u03b1": "a", "\u0391": "A",
    "\u0392": "B",
    "\u03b5": "e", "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u03b9": "i", "\u0399": "I",
    "\u03ba": "k", "\u039a": "K",
    "\u039c": "M",
    "\u03bd": "v", "\u039d": "N",
    "\u03bf": "o", "\u039f": "O",
    "\u03c1": "p", "\u03a1": "P",
    "\u03c4": "t", "\u03a4": "T",
    "\u03c5": "u", "\u03a5": "Y",
    "\u03c7": "x", "\u03a7": "X",
}

WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9\u0370-\u052F_.-]+")


class UnicodeStegoError(ValueError):
    """Raised when input to the Unicode steganography sanitizer is invalid."""


@dataclass(frozen=True)
class StegoFinding:
    """Single invisible character, tag payload, or homoglyph finding."""

    code: str
    severity: str
    offset: int
    message: str
    sample: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "offset": self.offset,
            "message": self.message,
            "sample": self.sample,
        }


@dataclass(frozen=True)
class SanitizationResult:
    """Sanitized text and forensic breakdown of stripped steganographic artifacts."""

    original_length: int
    clean_text: str
    was_modified: bool
    risk_score: int
    decoded_tag_payloads: Tuple[str, ...]
    counts_by_category: Dict[str, int]
    findings: Tuple[StegoFinding, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "original_length": self.original_length,
            "clean_length": len(self.clean_text),
            "clean_text": self.clean_text,
            "was_modified": self.was_modified,
            "risk_score": self.risk_score,
            "decoded_tag_payloads": list(self.decoded_tag_payloads),
            "counts_by_category": dict(self.counts_by_category),
            "findings": [f.to_dict() for f in self.findings],
        }


def encode_unicode_tags(ascii_text: str) -> str:
    """Helper to encode ASCII text into U+E0000 Unicode Tag block characters for testing."""
    out: List[str] = []
    for ch in ascii_text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            out.append(chr(0xE0000 + code))
    return "".join(out)


def _char_script(ch: str) -> Optional[str]:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"):
        if name.startswith(script + " "):
            return script
    return "OTHER"


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def sanitize_unicode_text(
    text: str,
    fold_mixed_script_homoglyphs: bool = True,
) -> SanitizationResult:
    """Detect and remove invisible Unicode stego, bidi overrides, and mixed-script homoglyphs."""
    if not isinstance(text, str):
        raise UnicodeStegoError("Input text must be a string.")

    findings: List[StegoFinding] = []
    counts = {
        "unicode_tags": 0,
        "zero_width": 0,
        "bidi_overrides": 0,
        "variation_selectors": 0,
        "mixed_script_tokens": 0,
    }
    decoded_tags: List[str] = []
    tag_buf: List[str] = []
    tag_start_offset: Optional[int] = None
    stripped_chars: List[str] = []

    def flush_tag_buf() -> None:
        nonlocal tag_start_offset
        if tag_buf:
            decoded = "".join(tag_buf)
            decoded_tags.append(decoded)
            findings.append(
                StegoFinding(
                    code="UNICODE_TAG_SMUGGLING",
                    severity="critical",
                    offset=tag_start_offset or 0,
                    message=f"Decoded {len(decoded)} smuggled Unicode Tag character(s).",
                    sample=decoded[:80],
                )
            )
            tag_buf.clear()
            tag_start_offset = None

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            counts["unicode_tags"] += 1
            if tag_start_offset is None:
                tag_start_offset = idx
            if 0xE0020 <= cp <= 0xE007E:
                tag_buf.append(chr(cp - 0xE0000))
            elif cp == 0xE007F:
                flush_tag_buf()
            continue

        flush_tag_buf()

        if cp in BIDI_CODEPOINTS:
            counts["bidi_overrides"] += 1
            findings.append(
                StegoFinding(
                    code="BIDI_OVERRIDE",
                    severity="critical",
                    offset=idx,
                    message=f"Bidirectional control character U+{cp:04X} stripped.",
                    sample=unicodedata.name(ch, f"U+{cp:04X}"),
                )
            )
            continue

        if cp in ZERO_WIDTH_CODEPOINTS:
            counts["zero_width"] += 1
            if counts["zero_width"] <= 5:
                findings.append(
                    StegoFinding(
                        code="ZERO_WIDTH_CHAR",
                        severity="high",
                        offset=idx,
                        message=f"Invisible zero-width character U+{cp:04X} stripped.",
                        sample=unicodedata.name(ch, f"U+{cp:04X}"),
                    )
                )
            continue

        if _is_variation_selector(cp):
            counts["variation_selectors"] += 1
            continue

        stripped_chars.append(ch)

    flush_tag_buf()
    intermediate = "".join(stripped_chars)

    # Mixed-script homoglyph scan and optional folding on Latin-containing tokens
    rebuilt_parts: List[str] = []
    last_end = 0
    for match in WORD_TOKEN_RE.finditer(intermediate):
        rebuilt_parts.append(intermediate[last_end : match.start()])
        token = match.group(0)
        scripts = {_char_script(c) for c in token}
        scripts.discard(None)
        if len(scripts) > 1 and "LATIN" in scripts:
            counts["mixed_script_tokens"] += 1
            folded = "".join(CONFUSABLE_TO_LATIN.get(c, c) for c in token)
            findings.append(
                StegoFinding(
                    code="MIXED_SCRIPT_HOMOGLYPH",
                    severity="high",
                    offset=match.start(),
                    message=f"Mixed-script token ({', '.join(sorted(scripts))}) detected.",
                    sample=f"{token} -> {folded}",
                )
            )
            rebuilt_parts.append(folded if fold_mixed_script_homoglyphs else token)
        else:
            rebuilt_parts.append(token)
        last_end = match.end()
    rebuilt_parts.append(intermediate[last_end:])
    clean_text = "".join(rebuilt_parts)

    risk_score = min(
        100,
        (45 if counts["unicode_tags"] else 0)
        + (40 if counts["bidi_overrides"] else 0)
        + min(30, counts["zero_width"] * 5)
        + (30 if counts["mixed_script_tokens"] else 0)
        + min(15, counts["variation_selectors"] * 3),
    )

    return SanitizationResult(
        original_length=len(text),
        clean_text=clean_text,
        was_modified=(clean_text != text) or any(v > 0 for v in counts.values()),
        risk_score=risk_score,
        decoded_tag_payloads=tuple(decoded_tags),
        counts_by_category=counts,
        findings=tuple(findings),
    )
