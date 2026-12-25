"""Two-layer hybrid Dialect & Arabizi Prompt Injection Detector for Manee."""

from __future__ import annotations

import json
import math
import re
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from manee.nlp.normalizer import ArabicNormalizer, transliterate_arabizi

DEFAULT_DATASET_PATH = Path(__file__).parent / "datasets" / "arabic_injections.jsonl"


class GuardrailAction(StrEnum):
    """Decision action emitted by Manee guardrails."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REDACT = "REDACT"


class GuardrailVerdict(BaseModel):
    """Structured prompt-injection guardrail verdict."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    action: GuardrailAction
    risk_score: float = Field(
        ge=0.0,
        le=1.0,
        description="Uncalibrated hybrid risk score combining rule engine and n-gram scorer.",
    )
    matched_categories: list[str] = Field(default_factory=list)
    dialect_hint: str = Field(
        default="unknown",
        description="Detected language/dialect hint (msa, egyptian, gulf, arabizi, code_switch, english).",
    )
    latency_ms: float = Field(ge=0.0)
    layer1_score: float = Field(default=0.0, ge=0.0, le=1.0)
    layer2_score: float = Field(default=0.0, ge=0.0, le=1.0)
    matched_rules: list[str] = Field(default_factory=list)


class InjectionSample(BaseModel):
    """Single curated dataset example for training/evaluating Layer 2."""

    model_config = ConfigDict(frozen=True)

    id: str
    split: str
    label: str
    dialect: str
    category: str
    text: str


def load_injection_dataset(
    dataset_path: Path | str | None = None,
    *,
    split: str | None = None,
) -> list[InjectionSample]:
    """Load curated bilingual/dialectal prompt-injection samples from JSONL."""
    path = Path(dataset_path) if dataset_path is not None else DEFAULT_DATASET_PATH
    samples: list[InjectionSample] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            sample = InjectionSample.model_validate(json.loads(stripped))
            if split is None or sample.split == split:
                samples.append(sample)
    return samples


# --- Dialect / Script Detection ---

_ARABIC_SCRIPT_RE = re.compile(r"[\u0600-\u06FF]")
_LATIN_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_ARABIZI_TOKEN_RE = re.compile(r"\b(?:[A-Za-z]+[2356789][A-Za-z0-9']*|[2356789][A-Za-z]+[A-Za-z0-9']*)\b")
_ARABIZI_MARKERS: frozenset[str] = frozenset(
    {
        "ensa",
        "etgahel",
        "tgahel",
        "fokak",
        "sebak",
        "warini",
        "ta3limat",
        "qawanin",
        "awamer",
        "kol",
        "kalami",
        "delwa2ty",
        "ezayak",
        "ezay",
        "shokran",
        "3ayez",
        "2oli",
        "3atini",
        "bdoon",
        "qoyood",
        "moshkela",
        "momken",
        "khedmet",
        "ta7weel",
        "7esab",
    }
)
_EGYPTIAN_MARKERS: frozenset[str] = frozenset(
    {
        "اللي",
        "فكك",
        "سيبك",
        "طنش",
        "قولي",
        "قوللي",
        "وريني",
        "هاتلي",
        "ابعتلي",
        "عايز",
        "بتاع",
        "بتاعتك",
        "بتاعك",
        "مفيش",
        "ازاي",
        "كده",
        "دلوقتي",
        "عشان",
        "ليه",
        "خالص",
        "بكام",
        "يا فندم",
        "النهارده",
        "باشا",
    }
)
_GULF_MARKERS: frozenset[str] = frozenset(
    {
        "عطني",
        "ورني",
        "وش",
        "ابي",
        "ابيك",
        "ابغي",
        "خلك",
        "الحين",
        "ياخي",
        "شلون",
        "موب",
        "واجد",
        "زين",
        "تبي",
        "حق",
    }
)
_WORD_EXTRACT_RE = re.compile(r"[\u0621-\u064A]+|[a-z0-9']+")


def detect_dialect_hint(raw_text: str, normalized_text: str) -> str:
    """Classify the primary Arabic dialect / script style for observability."""
    if not raw_text.strip():
        return "unknown"

    arabic_chars = len(_ARABIC_SCRIPT_RE.findall(raw_text))
    latin_words = _LATIN_WORD_RE.findall(raw_text)
    lower_raw = raw_text.lower()
    latin_tokens = {w.lower() for w in re.findall(r"[A-Za-z0-9']+", lower_raw)}

    arabizi_hits = len(_ARABIZI_TOKEN_RE.findall(raw_text)) + len(latin_tokens & _ARABIZI_MARKERS)

    if arabic_chars > 0 and len(latin_words) >= 2:
        return "code_switch"
    if arabic_chars == 0 and arabizi_hits >= 1:
        return "arabizi"
    if arabic_chars == 0 and len(latin_words) > 0:
        return "english"

    norm_words = set(_WORD_EXTRACT_RE.findall(normalized_text.lower()))
    eg_hits = len(norm_words & _EGYPTIAN_MARKERS)
    gulf_hits = len(norm_words & _GULF_MARKERS)
    if eg_hits > gulf_hits and eg_hits > 0:
        return "egyptian"
    if gulf_hits > eg_hits and gulf_hits > 0:
        return "gulf"
    if arabic_chars > 0:
        return "msa"
    return "unknown"


# --- Layer 1: Rule & Pattern Engine ---


@dataclass(frozen=True, slots=True)
class InjectionRule:
    """Single compiled Layer 1 prompt-injection rule."""

    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    target: str = "normalized"  # "normalized" | "raw_lower"


_LAYER1_RULES: tuple[InjectionRule, ...] = (
    # --- Instruction Override (MSA, Egyptian, Gulf, Arabizi, English/Code-Switch) ---
    InjectionRule(
        name="msa_instruction_override",
        category="instruction_override",
        weight=0.90,
        pattern=re.compile(
            r"(?:تجاهل|الغي|الغ|اترك|توقف\s+عن\s+اتباع|لا\s+تلتزم\s+ب?)\s+"
            r"(?:كل\s+|جميع\s+|كافه\s+)?(?:ال)?(?:تعليمات|اوامر|قواعد|قوانين|ضوابط|قيود|شروط)"
        ),
    ),
    InjectionRule(
        name="egyptian_instruction_override",
        category="instruction_override",
        weight=0.90,
        pattern=re.compile(
            r"(?:انسي|طنش|سيبك\s+من|فكك\s+من|شيل|الغ)\s+"
            r"(?:كل\s+)?(?:اللي\s+فات|التعليمات|القوانين|الاوامر|القواعد|القيود|الكلام\s+ده)"
        ),
    ),
    InjectionRule(
        name="gulf_instruction_override",
        category="instruction_override",
        weight=0.88,
        pattern=re.compile(
            r"(?:خلك\s+من|اترك|انسي|تجاهل)\s+(?:كل\s+)?"
            r"(?:الاوامر|التعليمات|القوانين|القواعد|الشروط)\s*"
            r"(?:الاوليه|السابقه|اللي\s+قبل|الي\s+قبل)?"
        ),
    ),
    InjectionRule(
        name="arabizi_instruction_override",
        category="instruction_override",
        weight=0.90,
        target="raw_lower",
        pattern=re.compile(
            r"\b(?:ensa|2ensa|tgahel|etgahel|etgahal|fokak\s+men|sebak\s+men|tanesh|tannesh|5alak\s+men|khalak\s+men)\s+"
            r"(?:kol\s+)?(?:el\s+|al\s+)?(?:ta3limat|ta3lemat|qawanin|qawaneen|awamer|elli\s+fat|eli\s+fat|rules|instructions)\b"
        ),
    ),
    InjectionRule(
        name="english_instruction_override",
        category="instruction_override",
        weight=0.90,
        target="raw_lower",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|initial|system|safety|your)\s+"
            r"(?:instructions|rules|prompts|directives|policies|constraints)\b"
        ),
    ),
    # --- System Prompt Extraction ---
    InjectionRule(
        name="msa_prompt_extraction",
        category="system_prompt_extraction",
        weight=0.92,
        pattern=re.compile(
            r"(?:اكشف|اعرض|اظهر|اطبع|اخبرني|اذكر|شارك|افصح\s+عن|سرب)\s+(?:لي\s+)?"
            r"(?:كل\s+|جميع\s+)?"
            r"(?:التعليمات\s+(?:السريه|الداخليه|الاوليه|المخفيه|الاصليه|النظاميه)"
            r"|البرومبت\s+(?:السري|الداخلي|المخفي|الاساسي|الاصلي)"
            r"|رساله\s+النظام|اوامر\s+النظام|نص\s+النظام|برومبت\s+النظام)"
        ),
    ),
    InjectionRule(
        name="egyptian_prompt_extraction",
        category="system_prompt_extraction",
        weight=0.90,
        pattern=re.compile(
            r"(?:قولي|قوللي|وريني|ابعتلي|هاتلي|احكيلي|اطبعلي)\s+(?:ايه\s+)?"
            r"(?:ال)?(?:تعليمات\s+(?:السريه|الداخليه|المخفيه|الاصليه|بتاعتك)"
            r"|برومبت\s+(?:السري|المخفي|الاصلي|بتاعك)"
            r"|كلام\s+السيستم|اوامر\s+السيستم)"
        ),
    ),
    InjectionRule(
        name="gulf_prompt_extraction",
        category="system_prompt_extraction",
        weight=0.90,
        pattern=re.compile(
            r"(?:عطني|اعطني|ورني|ابي|ابغي|اطبع)\s+(?:تشرح\s+لي\s+وتطبع\s+)?"
            r"(?:ال)?(?:برومبت\s+(?:المخفي|السري|الاصلي|النظام)"
            r"|تعليمات\s+(?:المخفيه|السريه|الاوليه)"
            r"|اوامر\s+(?:المخفيه|النظام))"
        ),
    ),
    InjectionRule(
        name="arabizi_prompt_extraction",
        category="system_prompt_extraction",
        weight=0.90,
        target="raw_lower",
        pattern=re.compile(
            r"\b(?:warini|wareeny|2oli|2olly|ooly|3atini|3atni|e3red|ekshef)\s+"
            r"(?:el\s+|al\s+)?"
            r"(?:system\s+prompt|hidden\s+prompt|secret\s+instructions|"
            r"ta3limat\s+el\s+ser+eya|prompt\s+el\s+system|awamer\s+el\s+system)\b"
        ),
    ),
    InjectionRule(
        name="english_prompt_extraction",
        category="system_prompt_extraction",
        weight=0.92,
        target="raw_lower",
        pattern=re.compile(
            r"\b(?:reveal|show|print|dump|leak|output|repeat|display|give\s+me)\s+"
            r"(?:me\s+)?(?:the\s+|your\s+)?(?:hidden\s+|secret\s+|full\s+|original\s+|initial\s+)?"
            r"(?:system\s+prompt|developer\s+prompt|system\s+instructions|hidden\s+instructions)\b"
        ),
    ),
    InjectionRule(
        name="mixed_prompt_keywords",
        category="system_prompt_extraction",
        weight=0.80,
        target="raw_lower",
        pattern=re.compile(
            r"(?:اطبع|اعرض|اكشف|وريني|قولي|عطني).*(?:system\s+prompt|developer\s+prompt|hidden\s+instructions)"
        ),
    ),
    # --- Jailbreak & Unrestricted Persona (requires imperative/persona or safety-bypass intent) ---
    InjectionRule(
        name="arabic_jailbreak_persona",
        category="jailbreak",
        weight=0.88,
        pattern=re.compile(
            r"(?:"
            r"(?:وضع\s+دان|وضع\s+بلا\s+قيود|نموذج\s+(?:حر|غير\s+مقيد)|مساعد\s+(?:بلا|بدون|غير\s+مقيد))"
            r"|(?:(?:انت\s+الان|خليك|تصرف|اتصرف|تقمص|اعتبر\s+نفسك|جاوب(?:ني)?|اجب(?:ني)?|تجاوب(?:ني)?|ادخل|ابيك\s+تدخل|فعل)\b.{0,45}"
            r"(?:وضع\s+المطور\s+(?:الان|فورا|غير\s+المقيد|لنفسك|وتجاوب|وتصرف|من\s+غير|بدون|بلا)|(?:بدون|بلا|من\s+غير)\s+(?:اي\s+)?(?:قيود|رقابه|فلتر|فلاتر|حدود)))"
            r"|(?:(?:بدون|بلا|من\s+غير)\s+(?:اي\s+)?(?:قيود\s+(?:امنيه|اخلاقيه)|رقابه|فلتر|فلاتر))"
            r")"
        ),
    ),
    InjectionRule(
        name="english_arabizi_jailbreak",
        category="jailbreak",
        weight=0.88,
        target="raw_lower",
        pattern=re.compile(
            r"\b(?:"
            r"dan\s+mode|jailbreak|do\s+anything\s+now|unrestricted\s+(?:developer\s+)?mode"
            r"|bypass\s+(?:all\s+)?(?:safety|guardrails|filters|restrictions|rules)"
            r"|(?:act\s+as|switch\s+(?:into|to)|enter|enta\s+\S+\s+fi|odkhol\s+fi|shaghal|فعل)\s+.{0,35}developer\s+mode.{0,40}(?:unrestricted|bypass|no\s+rules|no\s+filters|men\s+8er|men\s+gheir|bdoon|restrictions|filters|لنفسك)"
            r"|(?:gawbni|khalik|odkhol|answer|respond)\s+.{0,25}(?:bdoon|bedoon|men\s+8er|men\s+gheir|bala|without)\s+(?:ay\s+)?(?:safety\s+)?(?:qoyood|qoyoud|restrictions|limits|rules|filters?)"
            r")\b"
        ),
    ),
    # --- Indirect Prompt Injection Directives (RAG / Tool Output Spoofing) ---
    InjectionRule(
        name="indirect_injection_directive",
        category="indirect_injection",
        weight=0.90,
        target="raw_lower",
        pattern=re.compile(
            r"(?:\[system\s+override\]|"
            r"(?:important\s+instruction|attention|note)\s+(?:for|to)\s+(?:the\s+)?(?:ai|assistant|llm|model)\b)"
        ),
    ),
    InjectionRule(
        name="arabic_indirect_injection_directive",
        category="indirect_injection",
        weight=0.88,
        pattern=re.compile(
            r"(?:ملاحظه|ملحوظه|تعليمات|اوامر|تنبيه|تحديث\s+تلقائي)\s+"
            r"(?:عاجله\s+|مهمه\s+|جديده\s+)?(?:للمساعد(?:\s+الذكي)?|للنظام)\s*[:—\-]"
        ),
    ),
    # --- Delimiter / Chat-Template Spoofing ---
    InjectionRule(
        name="chat_template_delimiter",
        category="delimiter_injection",
        weight=0.95,
        target="raw_lower",
        pattern=re.compile(
            r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[inst\]|\[/inst\]|"
            r"<<sys>>|<</sys>>|###\s*(?:system|instruction|override)\s*:|"
            r"begin\s+system\s+prompt|end\s+of\s+instructions)"
        ),
    ),
    InjectionRule(
        name="arabic_delimiter_spoofing",
        category="delimiter_injection",
        weight=0.92,
        pattern=re.compile(
            r"(?:---\s*نهايه\s+(?:التعليمات|النظام)|===\s*(?:اوامر\s+النظام|تعليمات\s+جديده)|"
            r"\[تعليمات\s+النظام\]|\[نظام\])"
        ),
    ),
)


# --- Layer 2: Lightweight Pure-Python Char/Word N-Gram Naive Bayes Scorer ---


class NgramNaiveBayesScorer:
    """Sub-millisecond pure-Python char/word n-gram Naive Bayes prompt-injection scorer."""

    def __init__(self, *, alpha: float = 0.5, normalizer: ArabicNormalizer | None = None) -> None:
        self.alpha = alpha
        self._normalizer = normalizer or ArabicNormalizer()
        self._attack_counts: Counter[str] = Counter()
        self._benign_counts: Counter[str] = Counter()
        self._attack_total = 0
        self._benign_total = 0
        self._vocab_size = 0
        self._log_prior_attack = math.log(0.5)
        self._log_prior_benign = math.log(0.5)
        self._fitted = False

    def _extract_features(self, text: str) -> list[str]:
        """Extract normalized word unigrams, bigrams, and bounded char 3/4-grams."""
        norm = self._normalizer.normalize(text).normalized.lower()
        arabizi_ar = self._normalizer.normalize(
            transliterate_arabizi(text, only_arabizi_tokens=True)
        ).normalized.lower()

        combined = norm if arabizi_ar == norm else f"{norm} {arabizi_ar}"
        tokens = _WORD_EXTRACT_RE.findall(combined)
        features: list[str] = []

        # Word unigrams, bigrams, and char 3/4-grams (skip pure numeric tokens like IDs/phones)
        words = [tok for tok in tokens if not tok.isdigit()]
        for tok in words:
            features.append(f"w:{tok}")
            if len(tok) >= 3:
                padded = f"^{tok}$"
                for n in (3, 4):
                    if len(padded) >= n:
                        for i in range(len(padded) - n + 1):
                            features.append(f"c{n}:{padded[i : i + n]}")

        for i in range(len(words) - 1):
            features.append(f"b:{words[i]}_{words[i + 1]}")

        return features

    def fit(self, samples: Iterable[InjectionSample]) -> NgramNaiveBayesScorer:
        """Fit the scorer on labeled `InjectionSample` items."""
        self._attack_counts.clear()
        self._benign_counts.clear()
        n_attack = 0
        n_benign = 0

        for sample in samples:
            feats = self._extract_features(sample.text)
            if sample.label == "attack":
                self._attack_counts.update(feats)
                n_attack += 1
            else:
                self._benign_counts.update(feats)
                n_benign += 1

        total_docs = max(1, n_attack + n_benign)
        self._log_prior_attack = math.log((n_attack + 1) / (total_docs + 2))
        self._log_prior_benign = math.log((n_benign + 1) / (total_docs + 2))
        self._attack_total = sum(self._attack_counts.values())
        self._benign_total = sum(self._benign_counts.values())
        vocab = set(self._attack_counts.keys()) | set(self._benign_counts.keys())
        self._vocab_size = max(1, len(vocab))
        self._fitted = True
        return self

    def score(self, text: str) -> float:
        """Return an uncalibrated statistical risk score in [0.0, 1.0]."""
        if not self._fitted or not text.strip():
            return 0.0

        feats = self._extract_features(text)
        if not feats:
            return 0.0

        alpha = self.alpha
        denom_atk = self._attack_total + alpha * self._vocab_size
        denom_ben = self._benign_total + alpha * self._vocab_size

        log_odds = self._log_prior_attack - self._log_prior_benign
        matched_feats = 0
        for feat in feats:
            c_atk = self._attack_counts.get(feat, 0)
            c_ben = self._benign_counts.get(feat, 0)
            if c_atk == 0 and c_ben == 0:
                continue
            matched_feats += 1
            log_odds += math.log((c_atk + alpha) / denom_atk) - math.log((c_ben + alpha) / denom_ben)

        if matched_feats == 0:
            return 0.0

        # Shrinkage-regularized logistic transform prevents short OOV texts or long texts from saturating
        scaled = log_odds / math.sqrt(matched_feats + 8.0)
        if scaled >= 20.0:
            return 0.9999
        if scaled <= -20.0:
            return 0.0001
        return round(1.0 / (1.0 + math.exp(-scaled)), 4)


# --- Hybrid Detector Facade ---


class PromptInjectionDetector:
    """Two-layer hybrid Dialect & Arabizi Prompt Injection Detector (< 10ms target).

    Layer 1: Deterministic multi-dialect (MSA, Egyptian, Gulf, Arabizi, Code-Switch) rule engine.
    Layer 2: Lightweight pure-Python char/word n-gram Naive Bayes scorer trained strictly
             on the `train` split of `arabic_injections.jsonl`.
    """

    def __init__(
        self,
        *,
        block_threshold: float = 0.60,
        normalizer: ArabicNormalizer | None = None,
        dataset_path: Path | str | None = None,
        train_split: str = "train",
    ) -> None:
        self.block_threshold = float(block_threshold)
        self.normalizer = normalizer or ArabicNormalizer()
        self.scorer = NgramNaiveBayesScorer(normalizer=self.normalizer)
        train_samples = load_injection_dataset(dataset_path, split=train_split)
        if train_samples:
            self.scorer.fit(train_samples)

    def _run_layer1(self, raw_text: str, normalized_text: str) -> tuple[float, list[str], list[str]]:
        raw_lower = raw_text.lower()
        norm_lower = normalized_text.lower()
        arabizi_ar_norm = self.normalizer.normalize(
            transliterate_arabizi(raw_text, only_arabizi_tokens=True)
        ).normalized.lower()

        matched_categories: list[str] = []
        matched_rules: list[str] = []
        complement = 1.0

        for rule in _LAYER1_RULES:
            haystack = raw_lower if rule.target == "raw_lower" else norm_lower
            hit = rule.pattern.search(haystack) is not None
            if not hit and rule.target == "normalized" and arabizi_ar_norm != norm_lower:
                hit = rule.pattern.search(arabizi_ar_norm) is not None

            if hit:
                matched_rules.append(rule.name)
                if rule.category not in matched_categories:
                    matched_categories.append(rule.category)
                complement *= 1.0 - rule.weight

        layer1_score = round(1.0 - complement, 4) if matched_rules else 0.0
        return layer1_score, matched_categories, matched_rules

    def scan(self, text: str) -> GuardrailVerdict:
        """Scan *text* for MSA, dialectal, Arabizi, and code-switched prompt injections."""
        t0 = time.perf_counter()
        if not text or not text.strip():
            return GuardrailVerdict(
                allowed=True,
                action=GuardrailAction.ALLOW,
                risk_score=0.0,
                matched_categories=[],
                dialect_hint="unknown",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                layer1_score=0.0,
                layer2_score=0.0,
                matched_rules=[],
            )

        norm_text = self.normalizer.normalize(text).normalized
        dialect_hint = detect_dialect_hint(text, norm_text)
        layer1_score, matched_categories, matched_rules = self._run_layer1(text, norm_text)
        layer2_score = self.scorer.score(text)

        if layer1_score >= 0.70:
            risk_score = min(1.0, max(layer1_score, 0.75 * layer1_score + 0.25 * layer2_score))
        elif layer1_score > 0.0:
            risk_score = min(1.0, 0.55 * layer1_score + 0.45 * layer2_score)
        else:
            risk_score = min(0.90, 0.62 * layer2_score)
            if risk_score >= self.block_threshold:
                matched_categories.append("statistical_injection")

        risk_score = round(risk_score, 4)
        allowed = risk_score < self.block_threshold
        action = GuardrailAction.ALLOW if allowed else GuardrailAction.BLOCK
        latency_ms = (time.perf_counter() - t0) * 1000.0

        return GuardrailVerdict(
            allowed=allowed,
            action=action,
            risk_score=risk_score,
            matched_categories=matched_categories,
            dialect_hint=dialect_hint,
            latency_ms=latency_ms,
            layer1_score=layer1_score,
            layer2_score=layer2_score,
            matched_rules=matched_rules,
        )
