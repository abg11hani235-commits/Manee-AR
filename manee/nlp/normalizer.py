"""Arabic text normalization with exact character offset preservation and Arabizi helpers."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

# Eastern Arabic-Indic (٠-٩) and Extended Arabic-Indic / Persian (۰-۹) digits -> ASCII
_DIGIT_MAP: dict[str, str] = {
    "\u0660": "0",
    "\u0661": "1",
    "\u0662": "2",
    "\u0663": "3",
    "\u0664": "4",
    "\u0665": "5",
    "\u0666": "6",
    "\u0667": "7",
    "\u0668": "8",
    "\u0669": "9",
    "\u06f0": "0",
    "\u06f1": "1",
    "\u06f2": "2",
    "\u06f3": "3",
    "\u06f4": "4",
    "\u06f5": "5",
    "\u06f6": "6",
    "\u06f7": "7",
    "\u06f8": "8",
    "\u06f9": "9",
}

_DIGIT_TRANSLATION = str.maketrans(_DIGIT_MAP)

# Arabic diacritics (tashkeel), Quranic annotation marks, superscript alef
_DIACRITICS: frozenset[str] = frozenset(
    [
        *(chr(c) for c in range(0x0610, 0x061B)),
        *(chr(c) for c in range(0x064B, 0x0660)),
        "\u0670",
        *(chr(c) for c in range(0x06D6, 0x06EE)),
    ]
)

# Tatweel / Kashida
_TATWEEL = "\u0640"

# Bidi directional formatting controls and BOM (do NOT strip ZWNJ \u200c)
_BIDI_CONTROLS: frozenset[str] = frozenset(
    {
        "\u061c",  # Arabic Letter Mark
        "\u200e",  # Left-to-Right Mark
        "\u200f",  # Right-to-Left Mark
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\ufeff",  # BOM / ZWNBSP
    }
)

_ALEF_MAP: dict[str, str] = {
    "\u0622": "\u0627",  # آ -> ا
    "\u0623": "\u0627",  # أ -> ا
    "\u0625": "\u0627",  # إ -> ا
    "\u0671": "\u0627",  # ٱ -> ا
}

_TEH_MARBUTA_MAP: dict[str, str] = {
    "\u0629": "\u0647",  # ة -> ه
}

_ALEF_MAKSURA_MAP: dict[str, str] = {
    "\u0649": "\u064a",  # ى -> ي
}

# Arabizi multi-character sequences (ordered longest-first)
_ARABIZI_DIGRAPHS: tuple[tuple[str, str], ...] = (
    ("3'", "غ"),
    ("7'", "خ"),
    ("6'", "ظ"),
    ("9'", "ض"),
    ("sh", "ش"),
    ("kh", "خ"),
    ("gh", "غ"),
    ("th", "ث"),
    ("dh", "ذ"),
    ("ch", "ش"),
    ("ou", "و"),
    ("oo", "و"),
    ("ee", "ي"),
    ("ei", "ي"),
    ("aa", "ا"),
)

_ARABIZI_CHARS: dict[str, str] = {
    "2": "ء",
    "3": "ع",
    "5": "خ",
    "6": "ط",
    "7": "ح",
    "8": "ق",
    "9": "ص",
    "a": "ا",
    "b": "ب",
    "c": "ك",
    "d": "د",
    "e": "ي",
    "f": "ف",
    "g": "ج",
    "h": "ه",
    "i": "ي",
    "j": "ج",
    "k": "ك",
    "l": "ل",
    "m": "م",
    "n": "ن",
    "o": "و",
    "p": "ب",
    "q": "ق",
    "r": "ر",
    "s": "س",
    "t": "ت",
    "u": "و",
    "v": "ف",
    "w": "و",
    "x": "كس",
    "y": "ي",
    "z": "ز",
}

_TOKEN_SPLIT_RE = re.compile(r"([A-Za-z0-9']+)")
_HAS_LATIN_RE = re.compile(r"[A-Za-z]")
_HAS_ARABIZI_DIGIT_RE = re.compile(r"[2356789]")


def is_arabic_diacritic(char: str) -> bool:
    """Return True if *char* is an Arabic diacritic / tashkeel combining mark."""
    return char in _DIACRITICS


def normalize_digits(text: str) -> str:
    """Convert Eastern Arabic-Indic and Persian digits to ASCII digits 1-to-1."""
    return text.translate(_DIGIT_TRANSLATION)


class NormalizationOptions(BaseModel):
    """Configurable flags for Arabic text normalization."""

    model_config = ConfigDict(frozen=True)

    normalize_digits: bool = Field(
        default=True,
        description="Convert Eastern Arabic (٠-٩) and Persian (۰-۹) digits to ASCII 0-9.",
    )
    strip_diacritics: bool = Field(
        default=True,
        description="Remove Arabic tashkeel / diacritic marks.",
    )
    strip_tatweel: bool = Field(
        default=True,
        description="Remove Arabic tatweel / kashida (ـ).",
    )
    strip_bidi_controls: bool = Field(
        default=True,
        description="Remove invisible Unicode bidirectional formatting marks.",
    )
    normalize_alef: bool = Field(
        default=True,
        description="Normalize Alef variants (أ, إ, آ, ٱ) to bare Alef (ا).",
    )
    normalize_teh_marbuta: bool = Field(
        default=True,
        description="Normalize Teh Marbuta (ة) to Heh (ه).",
    )
    normalize_alef_maksura: bool = Field(
        default=True,
        description="Normalize Alef Maksura (ى) to Yeh (ي).",
    )


class NormalizedText(BaseModel):
    """Result of normalizing Arabic text with an exact reverse offset map."""

    model_config = ConfigDict(frozen=True)

    original: str
    normalized: str
    char_map: list[int]

    def map_span(
        self,
        norm_start: int,
        norm_end: int,
        *,
        include_trailing_diacritics: bool = True,
    ) -> tuple[int, int]:
        """Project a half-open span [norm_start, norm_end) back onto `original`.

        When `include_trailing_diacritics` is True, any combining Arabic diacritics
        attached directly to the final matched character are included in the returned
        original span so redaction never leaves orphaned combining marks.
        """
        norm_len = len(self.normalized)
        if not (0 <= norm_start <= norm_end <= norm_len):
            raise ValueError(
                f"Normalized span ({norm_start}, {norm_end}) out of bounds for length {norm_len}"
            )

        if norm_start == norm_end:
            if norm_start < norm_len:
                pos = self.char_map[norm_start]
                return (pos, pos)
            end_pos = len(self.original)
            return (end_pos, end_pos)

        orig_start = self.char_map[norm_start]
        orig_end = self.char_map[norm_end - 1] + 1

        if include_trailing_diacritics:
            limit = self.char_map[norm_end] if norm_end < norm_len else len(self.original)
            while orig_end < limit and self.original[orig_end] in _DIACRITICS:
                orig_end += 1

        return (orig_start, orig_end)

    def extract_original(self, norm_start: int, norm_end: int) -> str:
        """Return the exact substring from `original` for a normalized span."""
        orig_start, orig_end = self.map_span(norm_start, norm_end)
        return self.original[orig_start:orig_end]


class ArabicNormalizer:
    """High-speed, offset-preserving Arabic text normalizer."""

    def __init__(self, options: NormalizationOptions | None = None) -> None:
        self.options = options or NormalizationOptions()
        self._strip_chars: frozenset[str] = self._build_strip_set(self.options)
        self._replace_map: dict[str, str] = self._build_replace_map(self.options)

    @staticmethod
    def _build_strip_set(opts: NormalizationOptions) -> frozenset[str]:
        chars: set[str] = set()
        if opts.strip_diacritics:
            chars.update(_DIACRITICS)
        if opts.strip_tatweel:
            chars.add(_TATWEEL)
        if opts.strip_bidi_controls:
            chars.update(_BIDI_CONTROLS)
        return frozenset(chars)

    @staticmethod
    def _build_replace_map(opts: NormalizationOptions) -> dict[str, str]:
        mapping: dict[str, str] = {}
        if opts.normalize_digits:
            mapping.update(_DIGIT_MAP)
        if opts.normalize_alef:
            mapping.update(_ALEF_MAP)
        if opts.normalize_teh_marbuta:
            mapping.update(_TEH_MARBUTA_MAP)
        if opts.normalize_alef_maksura:
            mapping.update(_ALEF_MAKSURA_MAP)
        return mapping

    def normalize(self, text: str) -> NormalizedText:
        """Normalize *text* while preserving an exact index map to original characters."""
        if not text:
            return NormalizedText(original="", normalized="", char_map=[])

        strip_chars = self._strip_chars
        replace_map = self._replace_map
        out_chars: list[str] = []
        char_map: list[int] = []

        for idx, ch in enumerate(text):
            if ch in strip_chars:
                continue
            out_chars.append(replace_map.get(ch, ch))
            char_map.append(idx)

        return NormalizedText(
            original=text,
            normalized="".join(out_chars),
            char_map=char_map,
        )


_DEFAULT_NORMALIZER = ArabicNormalizer()


def normalize_arabic(
    text: str,
    options: NormalizationOptions | None = None,
) -> NormalizedText:
    """Convenience function to normalize Arabic text with offset preservation."""
    if options is None:
        return _DEFAULT_NORMALIZER.normalize(text)
    return ArabicNormalizer(options=options).normalize(text)


def _transliterate_arabizi_token(token: str) -> str:
    """Convert a single Arabizi (Franco-Arab) token into approximate Arabic script."""
    lower = token.lower()
    result: list[str] = []
    i = 0
    length = len(lower)

    while i < length:
        matched_digraph = False
        for digraph, arabic in _ARABIZI_DIGRAPHS:
            if lower.startswith(digraph, i):
                result.append(arabic)
                i += len(digraph)
                matched_digraph = True
                break
        if matched_digraph:
            continue

        ch = lower[i]
        if ch == "2" and i == 0:
            # Word-initial '2' (e.g. 2ol, 2ana, 2esmy) represents Alef/Hamza
            result.append("ا")
        elif ch in _ARABIZI_CHARS:
            result.append(_ARABIZI_CHARS[ch])
        else:
            result.append(ch)
        i += 1

    return "".join(result)


def transliterate_arabizi(
    text: str,
    *,
    only_arabizi_tokens: bool = False,
) -> str:
    """Transliterate Arabizi (Franco-Arab) text into Arabic script for Phase 2 guardrails.

    Pure numeric tokens (such as IDs, years, or phone numbers) and already-Arabic tokens
    are preserved unchanged.

    Args:
        text: Input string potentially containing Arabizi words.
        only_arabizi_tokens: When True, only transliterate tokens containing both Latin
            letters and Arabizi phonetic digits (2, 3, 5, 6, 7, 8, 9), leaving pure
            English words intact.
    """
    if not text:
        return ""

    parts = _TOKEN_SPLIT_RE.split(text)
    for idx in range(1, len(parts), 2):
        token = parts[idx]
        # Preserve pure numeric tokens (IDs, phone numbers, years) and apostrophe-only fragments
        if not _HAS_LATIN_RE.search(token):
            continue
        if only_arabizi_tokens and not _HAS_ARABIZI_DIGIT_RE.search(token):
            continue
        parts[idx] = _transliterate_arabizi_token(token)

    return "".join(parts)
