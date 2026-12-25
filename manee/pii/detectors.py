"""High-precision MENA PII detectors with mathematical checksum validators and conflict resolution."""

from __future__ import annotations

import datetime
import re
from collections.abc import Iterable

from manee.nlp.normalizer import ArabicNormalizer, NormalizedText, is_arabic_diacritic
from manee.pii.models import EntityType, PIIMatch

# Official CAPMAS Egyptian Governorate Codes (27 governorates + 88 Abroad)
EG_GOVERNORATES: dict[str, str] = {
    "01": "Cairo",
    "02": "Alexandria",
    "03": "Port Said",
    "04": "Suez",
    "11": "Damietta",
    "12": "Dakahlia",
    "13": "Sharqia",
    "14": "Qalyubia",
    "15": "Kafr El Sheikh",
    "16": "Gharbia",
    "17": "Monufia",
    "18": "Beheira",
    "19": "Ismailia",
    "21": "Giza",
    "22": "Beni Suef",
    "23": "Fayoum",
    "24": "Minya",
    "25": "Assiut",
    "26": "Sohag",
    "27": "Qena",
    "28": "Aswan",
    "29": "Luxor",
    "31": "Red Sea",
    "32": "New Valley",
    "33": "Matrouh",
    "34": "North Sinai",
    "35": "South Sinai",
    "88": "Abroad",
}

# ISO 13616 exact IBAN lengths for supported MENA jurisdictions
MENA_IBAN_LENGTHS: dict[str, int] = {
    "EG": 29,
    "SA": 24,
    "AE": 23,
}

# Specificity rank used as a tie-breaker in conflict resolution (higher wins)
_ENTITY_PRIORITY: dict[EntityType, int] = {
    EntityType.IBAN: 90,
    EntityType.AE_EMIRATES_ID: 85,
    EntityType.EG_NATIONAL_ID: 80,
    EntityType.CREDIT_CARD: 78,
    EntityType.EMAIL: 75,
    EntityType.SA_NATIONAL_ID: 72,
    EntityType.SA_IQAMA: 72,
    EntityType.AR_PHONE: 65,
    EntityType.AR_NAME: 50,
}

# --- Compiled Regex Patterns (operated on normalized text) ---

# Egyptian National ID: 14 digits (contiguous or structured dash/space grouping)
_EG_NID_RE = re.compile(
    r"(?<![A-Za-z0-9+])([23](?:\d{13}|[\s-]?\d{6}[\s-]?\d{2}[\s-]?\d{5}))(?![A-Za-z0-9])"
)

# Saudi National ID (1...) or Iqama (2...): 10 digits
_SA_ID_RE = re.compile(
    r"(?<![A-Za-z0-9+])([12](?:\d{9}|\d{3}-\d{3}-\d{3}))(?![A-Za-z0-9])"
)

# UAE Emirates ID: 784-YYYY-NNNNNNN-C (with dashes, spaces, or contiguous)
_AE_EID_RE = re.compile(
    r"(?<![A-Za-z0-9+])(784[\s-]?(?:19|20)\d{2}[\s-]?\d{7}[\s-]?\d)(?![A-Za-z0-9])"
)

# MENA IBANs: Egypt (29), Saudi Arabia (24), UAE (23), optional spaces/dashes
_MENA_IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    r"EG(?:[\s-]?\d){27}"
    r"|SA(?:[\s-]?\d){4}(?:[\s-]?[A-Za-z0-9]){18}"
    r"|AE(?:[\s-]?\d){21}"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# MENA Mobile Phones (supports spaces, dashes, dots, and parenthesized country codes)
_PHONE_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "EG",
        0.92,
        re.compile(
            r"(?<![A-Za-z0-9+])(?<!\d\.)(\(?(?:\+|00)20\)?[\s.\-]?0?1[0125](?:[\s.\-]?\d){8})(?![A-Za-z0-9]|\.\d)"
        ),
    ),
    (
        "SA",
        0.92,
        re.compile(
            r"(?<![A-Za-z0-9+])(?<!\d\.)(\(?(?:\+|00)966\)?[\s.\-]?0?5\d(?:[\s.\-]?\d){7})(?![A-Za-z0-9]|\.\d)"
        ),
    ),
    (
        "AE",
        0.92,
        re.compile(
            r"(?<![A-Za-z0-9+])(?<!\d\.)(\(?(?:\+|00)971\)?[\s.\-]?0?5[024568](?:[\s.\-]?\d){7})(?![A-Za-z0-9]|\.\d)"
        ),
    ),
    (
        "EG",
        0.88,
        re.compile(r"(?<![A-Za-z0-9+])(?<!\d\.)(01[0125](?:[\s.\-]?\d){8})(?![A-Za-z0-9]|\.\d)"),
    ),
    (
        "SA/AE",
        0.88,
        re.compile(r"(?<![A-Za-z0-9+])(?<!\d\.)(05\d(?:[\s.\-]?\d){7})(?![A-Za-z0-9]|\.\d)"),
    ),
)

# Credit Cards: standard grouped or contiguous 13-19 digits
_CREDIT_CARD_RE = re.compile(
    r"(?<![A-Za-z0-9+])("
    r"\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}(?:[\s-]\d{3})?"
    r"|\d{4}[\s-]\d{6}[\s-]\d{5}"
    r"|\d{13,19}"
    r")(?![A-Za-z0-9])"
)

# Email addresses
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9._%+-])"
)

# --- Contextual Arabic Name Detection ---

# Strong self-identification / explicit label cues (allow 1+ name units)
_STRONG_NAME_CUES = (
    r"الاسم\s+الكامل",
    r"الاسم\s+الثلاثي",
    r"الاسم\s+الرباعي",
    r"اسم\s+العميل",
    r"اسم\s+المواطن",
    r"اسم\s+المستخدم",
    r"اسم\s+المريض",
    r"اسم\s+الطالب",
    r"اسم\s+الموظف",
    r"اسم\s+المستفيد",
    r"اسمي",
    r"الاسم",
)

# Role / honorific cues (require 2+ name units or a compound unit to avoid false positives)
_ROLE_NAME_CUES = (
    r"صاحب\s+الحساب",
    r"حامل\s+البطاقه",
    r"مقدم\s+الطلب",
    r"المواطن",
    r"المواطنه",
    r"العميل",
    r"العميله",
    r"السيد",
    r"السيده",
    r"الاستاذ",
    r"الاستاذه",
    r"الدكتور",
    r"الدكتوره",
    r"المهندس",
    r"المهندسه",
    r"المريض",
    r"المريضه",
    r"الموظف",
    r"الموظفه",
    r"المدعو",
    r"المدعوه",
    r"المستفيد",
    r"المستفيده",
    r"انا",
)

_STRONG_CUE_SET: frozenset[str] = frozenset(
    {
        "اسمي",
        "الاسم",
        "الاسم الكامل",
        "الاسم الثلاثي",
        "الاسم الرباعي",
        "اسم العميل",
        "اسم المواطن",
        "اسم المستخدم",
        "اسم المريض",
        "اسم الطالب",
        "اسم الموظف",
        "اسم المستفيد",
    }
)

_ALL_CUES_PATTERN = "|".join([*_STRONG_NAME_CUES, *_ROLE_NAME_CUES])
_NAME_CUE_RE = re.compile(
    rf"(?<![\u0621-\u064A])(?P<cue>{_ALL_CUES_PATTERN})(?![\u0621-\u064A])"
    r"(?P<sep>\s*(?:[:：\-/]\s*|\s+(?:هو|هي)\s+|\s+))"
)

_ARABIC_WORD_RE = re.compile(r"[\u0621-\u064A]+")
_LATIN_NAME_WORD_RE = re.compile(r"[A-Z][a-z]{1,24}(?:[-'][A-Za-z]{1,24})*")
_LATIN_NAME_STOPWORDS: frozenset[str] = frozenset(
    {
        "not",
        "important",
        "unknown",
        "none",
        "null",
        "error",
        "system",
        "please",
        "account",
        "phone",
        "email",
        "hello",
        "dear",
        "my",
        "the",
        "and",
        "for",
        "with",
        "from",
        "now",
        "later",
        "secret",
        "private",
    }
)

# Compound prefix connectors that tightly bind to the following token
_COMPOUND_PREFIXES: frozenset[str] = frozenset({"ابو", "ابا", "ابي", "ام", "بن", "ابن", "بنت"})
_COMPOUND_SUFFIXES: frozenset[str] = frozenset({"الدين", "الله", "الاسلام", "الحق", "الرحمن"})

# Normalized Arabic stopwords and PII field labels that terminate a name span
_ARABIC_NAME_STOPWORDS: frozenset[str] = frozenset(
    {
        # PII & form labels
        "رقم",
        "رقمي",
        "رقمه",
        "رقمها",
        "الرقم",
        "هاتف",
        "هاتفي",
        "الهاتف",
        "جوال",
        "جوالي",
        "الجوال",
        "موبايل",
        "موبايلي",
        "تليفون",
        "تلفون",
        "هويه",
        "هويتي",
        "الهويه",
        "اقامه",
        "اقامتي",
        "الاقامه",
        "بطاقه",
        "بطاقتي",
        "البطاقه",
        "حساب",
        "حسابي",
        "الحساب",
        "بريد",
        "بريدي",
        "البريد",
        "ايميل",
        "ايميلي",
        "عنوان",
        "عنواني",
        "العنوان",
        "تاريخ",
        "ميلاد",
        "الميلاد",
        "قومي",
        "القومي",
        "وطني",
        "الوطني",
        "اماراتيه",
        "الاماراتيه",
        "ايبان",
        "الايبان",
        "المبلغ",
        "الفرع",
        "البنك",
        "الشركه",
        "الطلب",
        "طلب",
        "طلبي",
        "شكوي",
        "استعلام",
        "تحويل",
        "تحديث",
        "تفعيل",
        # Prepositions, conjunctions, pronouns
        "من",
        "في",
        "الي",
        "عن",
        "مع",
        "حتي",
        "او",
        "ثم",
        "و",
        "هو",
        "هي",
        "هم",
        "هن",
        "نحن",
        "انا",
        "انت",
        "انتي",
        "هذا",
        "هذه",
        "ذلك",
        "تلك",
        "التي",
        "الذي",
        "الذين",
        "ان",
        "انه",
        "انها",
        "بان",
        "لانه",
        "لانها",
        "بشان",
        "بخصوص",
        "حول",
        "ضد",
        "عند",
        "لدي",
        "عندي",
        "لديه",
        "لديها",
        "معنا",
        "لكم",
        "لنا",
        # Common verbs & discourse words
        "اريد",
        "احتاج",
        "اطلب",
        "اتواصل",
        "ارغب",
        "يريد",
        "تريد",
        "يطلب",
        "تطلب",
        "يحتاج",
        "تحتاج",
        "مسجل",
        "مسجله",
        "يحمل",
        "تحمل",
        "مقيم",
        "مقيمه",
        "ساكن",
        "يعمل",
        "تعمل",
        "قدم",
        "قدمت",
        "تقدم",
        "ارسل",
        "ارسلت",
        "استلم",
        "تواصل",
        "يرجي",
        "ارجو",
        "نرجو",
        "شكرا",
        "تحياتي",
        "السلام",
        "مرحبا",
        "اهلا",
        "لقد",
        "قد",
        "كان",
        "كانت",
        "يكون",
        "تكون",
        "ليس",
        "ليست",
        "غير",
        "مش",
        "ميش",
        "موش",
        "مو",
        "مب",
        "موب",
        "مهم",
        "مهمه",
        "مهما",
        "ضروري",
        "لازم",
        "معروف",
        "معروفه",
        "متوفر",
        "متوفره",
        "موجود",
        "موجوده",
        "مكتوب",
        "فاضي",
        "بلاش",
        "دلوقتي",
        "الحين",
        "الان",
        "حاليا",
        "لسه",
        "لسا",
        "مفيش",
        "مافي",
        "مافيش",
        "لا",
        "ما",
        "لم",
        "لن",
        "ابدا",
        "خالص",
        "اصلا",
        "يعني",
        "طيب",
        "تمام",
        "عادي",
        "حاجه",
        "شي",
        "شيء",
        "شخصي",
        "سري",
        "خاص",
        "فاهم",
        "عارف",
        "محتاج",
        "عايز",
        "عاوز",
        "رايح",
        "جاي",
        "بخير",
        "كويس",
        "معلش",
        "اسف",
        "متاسف",
        "بتصل",
        "بسال",
        "بعت",
        "ابعت",
        "عميل",
        "عميله",
        "مواطن",
        "مواطنه",
        "مستخدم",
        "مريض",
        "طالب",
        "موظف",
        "قديم",
        "جديد",
        "فقط",
        "جدا",
        "ايضا",
        "هنا",
        "هناك",
        "اليوم",
        "امس",
        "غدا",
        # Courtesy adjectives (prevent "العميل الكريم" / "المواطن الفاضل" false positives)
        "الكريم",
        "الكريمه",
        "العزيز",
        "العزيزه",
        "المحترم",
        "المحترمه",
        "الفاضل",
        "الفاضله",
        "الجديد",
        "الجديده",
        "الحالي",
        "الحاليه",
        "السابق",
        "السابقه",
        "المقيم",
        "المقيمه",
        "مصري",
        "سعودي",
        "اماراتي",
    }
)


# --- Mathematical Checksum Validators ---


def luhn_checksum_valid(digits: str) -> bool:
    """Validate an ASCII digit string using the ISO/IEC 7812 Luhn (Mod-10) algorithm."""
    if not digits or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def validate_eg_national_id(digits: str, *, reference_date: datetime.date | None = None) -> dict[str, str] | None:
    """Validate a 14-digit Egyptian National ID.

    Checks:
    - Exact length of 14 ASCII digits
    - Century digit in {'2', '3'} (1900s or 2000s)
    - Valid Gregorian calendar birth date (YYMMDD), not in the future
    - Valid official CAPMAS governorate code (01-35 official set, or 88 Abroad)
    - Non-zero sequence number (d[9:13] != '0000')
    """
    if len(digits) != 14 or not digits.isascii() or not digits.isdigit():
        return None

    century = digits[0]
    if century not in {"2", "3"}:
        return None

    year = (1900 if century == "2" else 2000) + int(digits[1:3])
    month = int(digits[3:5])
    day = int(digits[5:7])
    try:
        birth_date = datetime.date(year, month, day)
    except ValueError:
        return None

    today = reference_date or datetime.date.today()
    if birth_date > today:
        return None

    gov_code = digits[7:9]
    governorate = EG_GOVERNORATES.get(gov_code)
    if governorate is None:
        return None

    if digits[9:13] == "0000":
        return None

    gender = "male" if int(digits[12]) % 2 == 1 else "female"
    return {
        "country": "EG",
        "birth_date": birth_date.isoformat(),
        "governorate_code": gov_code,
        "governorate": governorate,
        "gender": gender,
    }


def validate_sa_national_id(digits: str) -> tuple[EntityType, dict[str, str]] | None:
    """Validate a 10-digit Saudi National ID (prefix 1) or Iqama (prefix 2) via Luhn."""
    if len(digits) != 10 or not digits.isascii() or not digits.isdigit():
        return None
    if digits[0] not in {"1", "2"}:
        return None
    if len(set(digits)) == 1:
        return None
    if not luhn_checksum_valid(digits):
        return None

    if digits[0] == "1":
        return EntityType.SA_NATIONAL_ID, {"country": "SA", "resident_type": "citizen"}
    return EntityType.SA_IQAMA, {"country": "SA", "resident_type": "iqama"}


def validate_ae_emirates_id(digits: str, *, reference_date: datetime.date | None = None) -> dict[str, str] | None:
    """Validate a 15-digit UAE Emirates ID (784-YYYY-NNNNNNN-C) via prefix, year, and Luhn."""
    if len(digits) != 15 or not digits.isascii() or not digits.isdigit():
        return None
    if not digits.startswith("784"):
        return None

    year = int(digits[3:7])
    current_year = (reference_date or datetime.date.today()).year
    if not (1900 <= year <= current_year):
        return None

    if digits[7:14] == "0000000":
        return None

    if not luhn_checksum_valid(digits):
        return None

    return {"country": "AE", "birth_year": str(year)}


def validate_mena_iban(raw_iban: str) -> tuple[str, dict[str, str]] | None:
    """Validate an EG (29), SA (24), or AE (23) IBAN via ISO 7064 Mod-97-10 checksum."""
    cleaned = re.sub(r"[\s-]+", "", raw_iban).upper()
    if len(cleaned) < 4:
        return None

    country = cleaned[:2]
    expected_len = MENA_IBAN_LENGTHS.get(country)
    if expected_len is None or len(cleaned) != expected_len:
        return None

    check_digits = cleaned[2:4]
    if not check_digits.isdigit() or not (2 <= int(check_digits) <= 98):
        return None

    # Validate country-specific BBAN character classes
    bban = cleaned[4:]
    if country in {"EG", "AE"} and not bban.isdigit():
        return None
    if country == "SA" and not (bban[:2].isdigit() and bban[2:].isascii() and bban[2:].isalnum()):
        return None

    rearranged = bban + cleaned[:4]
    numeric_chars: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_chars.append(ch)
        elif "A" <= ch <= "Z":
            numeric_chars.append(str(ord(ch) - 55))
        else:
            return None

    if int("".join(numeric_chars)) % 97 != 1:
        return None

    return cleaned, {"country": country, "iban_length": str(expected_len)}


def _identify_card_network(digits: str) -> str | None:
    """Return payment network name if *digits* matches a known BIN & length, else None."""
    length = len(digits)
    if digits.startswith("4") and length in {13, 16, 19}:
        return "visa"
    if length == 16:
        prefix2 = int(digits[:2])
        prefix4 = int(digits[:4])
        prefix6 = int(digits[:6])
        if 51 <= prefix2 <= 55 or 2221 <= prefix4 <= 2720:
            return "mastercard"
        if 507803 <= prefix6 <= 507810:
            return "meeza"
        if digits.startswith(("6011", "65")) or 644 <= int(digits[:3]) <= 649:
            return "discover"
    if length == 15 and digits.startswith(("34", "37")):
        return "amex"
    return None


def validate_credit_card(raw_card: str) -> tuple[str, dict[str, str]] | None:
    """Validate a payment card number via BIN prefix/length and Luhn checksum."""
    digits = re.sub(r"[\s-]+", "", raw_card)
    if not (13 <= len(digits) <= 19) or not digits.isascii() or not digits.isdigit():
        return None
    if len(set(digits)) == 1:
        return None
    network = _identify_card_network(digits)
    if network is None:
        return None
    if not luhn_checksum_valid(digits):
        return None
    return digits, {"network": network}


# --- Individual Detectors ---


def _strip_diacritics_only(text: str) -> str:
    """Remove only Arabic diacritics and tatweel while keeping original letters (e.g., آ vs ا, ى vs ي)."""
    return "".join(ch for ch in text if not is_arabic_diacritic(ch) and ch != "\u0640")


def _is_name_stopword(norm_word: str, raw_word_no_diacritics: str) -> bool:
    """Return True if the Arabic token should terminate a contextual name span."""
    # Distinguish preposition "على" (on/upon) from personal name "علي" (Ali)
    if raw_word_no_diacritics == "على":
        return True
    if norm_word in _ARABIC_NAME_STOPWORDS:
        return True
    # Handle proclitic "و" attached to a stopword (e.g., "ورقم", "وهويتي", "وحسابي", "وبريدي")
    return len(norm_word) > 2 and norm_word.startswith("و") and norm_word[1:] in _ARABIC_NAME_STOPWORDS


class MENAPIIDetector:
    """Modular, low-latency MENA PII detector with conflict resolution."""

    def __init__(
        self,
        *,
        normalizer: ArabicNormalizer | None = None,
        enabled_entities: Iterable[EntityType] | None = None,
    ) -> None:
        self.normalizer = normalizer or ArabicNormalizer()
        self.enabled_entities: frozenset[EntityType] = (
            frozenset(enabled_entities) if enabled_entities is not None else frozenset(EntityType)
        )

    def detect(self, text: str) -> list[PIIMatch]:
        """Detect all validated MENA PII entities in *text* with exact original spans."""
        if not text:
            return []

        norm_doc = self.normalizer.normalize(text)
        candidates: list[PIIMatch] = []
        enabled = self.enabled_entities

        if EntityType.IBAN in enabled:
            candidates.extend(self._detect_ibans(norm_doc))
        if EntityType.AE_EMIRATES_ID in enabled:
            candidates.extend(self._detect_ae_emirates_ids(norm_doc))
        if EntityType.EG_NATIONAL_ID in enabled:
            candidates.extend(self._detect_eg_national_ids(norm_doc))
        if EntityType.SA_NATIONAL_ID in enabled or EntityType.SA_IQAMA in enabled:
            candidates.extend(self._detect_sa_ids(norm_doc))
        if EntityType.CREDIT_CARD in enabled:
            candidates.extend(self._detect_credit_cards(norm_doc))
        if EntityType.EMAIL in enabled:
            candidates.extend(self._detect_emails(norm_doc))
        if EntityType.AR_PHONE in enabled:
            candidates.extend(self._detect_mena_phones(norm_doc))
        if EntityType.AR_NAME in enabled:
            candidates.extend(self._detect_arabic_names(norm_doc))

        return resolve_conflicts(candidates)

    def _build_match(
        self,
        norm_doc: NormalizedText,
        norm_start: int,
        norm_end: int,
        *,
        entity_type: EntityType,
        normalized_value: str,
        confidence: float,
        detector: str,
        metadata: dict[str, str] | None = None,
    ) -> PIIMatch:
        orig_start, orig_end = norm_doc.map_span(norm_start, norm_end)
        return PIIMatch(
            entity_type=entity_type,
            start=orig_start,
            end=orig_end,
            text=norm_doc.original[orig_start:orig_end],
            normalized_value=normalized_value,
            confidence=confidence,
            detector=detector,
            metadata=metadata or {},
        )

    def _detect_ibans(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for m in _MENA_IBAN_RE.finditer(norm_doc.normalized):
            validated = validate_mena_iban(m.group(1))
            if validated is None:
                continue
            cleaned, meta = validated
            matches.append(
                self._build_match(
                    norm_doc,
                    m.start(1),
                    m.end(1),
                    entity_type=EntityType.IBAN,
                    normalized_value=cleaned,
                    confidence=0.99,
                    detector="mena_iban",
                    metadata=meta,
                )
            )
        return matches

    def _detect_ae_emirates_ids(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for m in _AE_EID_RE.finditer(norm_doc.normalized):
            digits = re.sub(r"[\s-]+", "", m.group(1))
            meta = validate_ae_emirates_id(digits)
            if meta is None:
                continue
            matches.append(
                self._build_match(
                    norm_doc,
                    m.start(1),
                    m.end(1),
                    entity_type=EntityType.AE_EMIRATES_ID,
                    normalized_value=digits,
                    confidence=0.97,
                    detector="ae_emirates_id",
                    metadata=meta,
                )
            )
        return matches

    def _detect_eg_national_ids(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for m in _EG_NID_RE.finditer(norm_doc.normalized):
            digits = re.sub(r"[\s-]+", "", m.group(1))
            meta = validate_eg_national_id(digits)
            if meta is None:
                continue
            matches.append(
                self._build_match(
                    norm_doc,
                    m.start(1),
                    m.end(1),
                    entity_type=EntityType.EG_NATIONAL_ID,
                    normalized_value=digits,
                    confidence=0.95,
                    detector="eg_national_id",
                    metadata=meta,
                )
            )
        return matches

    def _detect_sa_ids(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for m in _SA_ID_RE.finditer(norm_doc.normalized):
            digits = re.sub(r"[\s-]+", "", m.group(1))
            validated = validate_sa_national_id(digits)
            if validated is None:
                continue
            entity_type, meta = validated
            if entity_type not in self.enabled_entities:
                continue
            matches.append(
                self._build_match(
                    norm_doc,
                    m.start(1),
                    m.end(1),
                    entity_type=entity_type,
                    normalized_value=digits,
                    confidence=0.94,
                    detector="sa_national_id",
                    metadata=meta,
                )
            )
        return matches

    def _detect_credit_cards(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for m in _CREDIT_CARD_RE.finditer(norm_doc.normalized):
            validated = validate_credit_card(m.group(1))
            if validated is None:
                continue
            digits, meta = validated
            matches.append(
                self._build_match(
                    norm_doc,
                    m.start(1),
                    m.end(1),
                    entity_type=EntityType.CREDIT_CARD,
                    normalized_value=digits,
                    confidence=0.95,
                    detector="credit_card",
                    metadata=meta,
                )
            )
        return matches

    def _detect_emails(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for m in _EMAIL_RE.finditer(norm_doc.normalized):
            raw_email = m.group(1)
            matches.append(
                self._build_match(
                    norm_doc,
                    m.start(1),
                    m.end(1),
                    entity_type=EntityType.EMAIL,
                    normalized_value=raw_email.lower(),
                    confidence=0.96,
                    detector="email",
                )
            )
        return matches

    def _detect_mena_phones(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for country, confidence, pattern in _PHONE_PATTERNS:
            for m in pattern.finditer(norm_doc.normalized):
                raw_phone = m.group(1)
                canonical = re.sub(r"[\s.\-()]+", "", raw_phone)
                if canonical.startswith("00"):
                    canonical = "+" + canonical[2:]
                matches.append(
                    self._build_match(
                        norm_doc,
                        m.start(1),
                        m.end(1),
                        entity_type=EntityType.AR_PHONE,
                        normalized_value=canonical,
                        confidence=confidence,
                        detector="mena_phone",
                        metadata={"country": country},
                    )
                )
        return matches

    def _detect_arabic_names(self, norm_doc: NormalizedText) -> list[PIIMatch]:
        """Detect contextual Arabic compound names anchored to Arabic identity cues."""
        matches: list[PIIMatch] = []
        norm_text = norm_doc.normalized

        for cue_match in _NAME_CUE_RE.finditer(norm_text):
            cue_normalized = re.sub(r"\s+", " ", cue_match.group("cue").strip())
            is_strong_cue = cue_normalized in _STRONG_CUE_SET
            cursor = cue_match.end()

            # Collect consecutive Arabic tokens separated solely by horizontal whitespace
            tokens: list[tuple[int, int, str, str]] = []
            pos = cursor
            while pos < len(norm_text) and len(tokens) < 8:
                word_match = _ARABIC_WORD_RE.match(norm_text, pos)
                if word_match is None:
                    break
                w_start, w_end = word_match.start(), word_match.end()
                norm_word = word_match.group(0)
                raw_word = _strip_diacritics_only(norm_doc.extract_original(w_start, w_end))
                tokens.append((w_start, w_end, norm_word, raw_word))

                # Advance only over spaces/tabs; stop at newlines, punctuation, or digits
                next_pos = w_end
                while next_pos < len(norm_text) and norm_text[next_pos] in {" ", "\t"}:
                    next_pos += 1
                if next_pos == w_end:
                    break
                pos = next_pos

            if not tokens:
                # Fallback: Arabic identity cue followed by capitalized Latin name (e.g. "اسمي Ahmed Hassan")
                latin_tokens: list[tuple[int, int, str]] = []
                lpos = cursor
                while lpos < len(norm_text) and len(latin_tokens) < 4:
                    lm = _LATIN_NAME_WORD_RE.match(norm_text, lpos)
                    if lm is None:
                        break
                    lw = lm.group(0)
                    if lw.lower() in _LATIN_NAME_STOPWORDS:
                        break
                    latin_tokens.append((lm.start(), lm.end(), lw))
                    next_lpos = lm.end()
                    while next_lpos < len(norm_text) and norm_text[next_lpos] in {" ", "\t"}:
                        next_lpos += 1
                    if next_lpos == lm.end():
                        break
                    lpos = next_lpos

                if latin_tokens and (is_strong_cue or len(latin_tokens) >= 2):
                    l_start = latin_tokens[0][0]
                    l_end = latin_tokens[-1][1]
                    canonical_latin = " ".join(tok[2].lower() for tok in latin_tokens)
                    matches.append(
                        self._build_match(
                            norm_doc,
                            l_start,
                            l_end,
                            entity_type=EntityType.AR_NAME,
                            normalized_value=canonical_latin,
                            confidence=0.86 if len(latin_tokens) >= 2 else 0.76,
                            detector="arabic_bilingual_name",
                            metadata={"cue": cue_normalized, "script": "latin"},
                        )
                    )
                continue

            # Parse up to 4 semantic name units (compound units count as 1 unit)
            consumed_end_idx = 0
            unit_count = 0
            has_compound = False
            i = 0
            total_tokens = len(tokens)

            while i < total_tokens and unit_count < 4:
                _, _, norm_w, raw_w = tokens[i]

                # 1. Compound prefix: "عبد" + "ال..." (e.g. عبد الرحمن, عبد الله)
                if norm_w == "عبد" and i + 1 < total_tokens:
                    next_norm = tokens[i + 1][2]
                    if next_norm.startswith("ال") and len(next_norm) >= 4:
                        i += 2
                        unit_count += 1
                        has_compound = True
                        consumed_end_idx = i
                        continue

                # 2. Family / tribe prefix "آل" (verified via raw Alef-madda or after unit >= 1)
                if (raw_w == "آل" or (norm_w == "ال" and unit_count >= 1)) and i + 1 < total_tokens:
                    next_norm, next_raw = tokens[i + 1][2], tokens[i + 1][3]
                    if not _is_name_stopword(next_norm, next_raw) and len(next_norm) >= 2:
                        i += 2
                        unit_count += 1
                        has_compound = True
                        consumed_end_idx = i
                        continue

                # 3. Kunya / patronymic prefixes: أبو / أم / بن / ابن / بنت
                if norm_w in _COMPOUND_PREFIXES and i + 1 < total_tokens:
                    next_norm, next_raw = tokens[i + 1][2], tokens[i + 1][3]
                    if not _is_name_stopword(next_norm, next_raw) and len(next_norm) >= 2:
                        i += 2
                        unit_count += 1
                        has_compound = True
                        consumed_end_idx = i
                        continue

                # Stopword or single-letter noise terminates the name span
                if len(norm_w) < 2 or _is_name_stopword(norm_w, raw_w):
                    break

                # 4. Compound suffixes: نور الدين, صلاح الدين, سيف الله
                if i + 1 < total_tokens and tokens[i + 1][2] in _COMPOUND_SUFFIXES:
                    i += 2
                    unit_count += 1
                    has_compound = True
                    consumed_end_idx = i
                    continue

                # Standard single name token (also detect joined "عبدالرحمن" / "عبدالله" as compound)
                if norm_w.startswith("عبدال") and len(norm_w) >= 7:
                    has_compound = True
                i += 1
                unit_count += 1
                consumed_end_idx = i

            # Precision gate: role cues require 2+ tokens (or a compound name); strong cues allow 1+
            if consumed_end_idx == 0:
                continue
            if not is_strong_cue and consumed_end_idx < 2 and not has_compound:
                continue

            span_norm_start = tokens[0][0]
            span_norm_end = tokens[consumed_end_idx - 1][1]
            canonical_name = " ".join(tok[2] for tok in tokens[:consumed_end_idx])
            confidence = 0.88 if (consumed_end_idx >= 2 or has_compound) else 0.78

            matches.append(
                self._build_match(
                    norm_doc,
                    span_norm_start,
                    span_norm_end,
                    entity_type=EntityType.AR_NAME,
                    normalized_value=canonical_name,
                    confidence=confidence,
                    detector="arabic_contextual_name",
                    metadata={
                        "cue": cue_normalized,
                        "compound": str(has_compound).lower(),
                    },
                )
            )

        return matches


def resolve_conflicts(matches: list[PIIMatch]) -> list[PIIMatch]:
    """Resolve overlapping PII spans deterministically.

    Prefers higher confidence, higher entity specificity, longer spans, and earlier
    offsets. Returns strictly non-overlapping matches sorted ascending by `start`.
    """
    if len(matches) <= 1:
        return list(matches)

    ranked = sorted(
        matches,
        key=lambda m: (
            -m.confidence,
            -_ENTITY_PRIORITY.get(m.entity_type, 0),
            -(m.end - m.start),
            m.start,
        ),
    )

    selected: list[PIIMatch] = []
    for candidate in ranked:
        overlaps = any(
            candidate.start < existing.end and existing.start < candidate.end
            for existing in selected
        )
        if not overlaps:
            selected.append(candidate)

    selected.sort(key=lambda m: (m.start, m.end))
    return selected
