"""Tests for high-precision MENA PII detectors, checksum validators, and conflict resolution."""

from __future__ import annotations

import datetime

import pytest

from manee.pii.detectors import (
    MENAPIIDetector,
    luhn_checksum_valid,
    resolve_conflicts,
    validate_ae_emirates_id,
    validate_credit_card,
    validate_eg_national_id,
    validate_mena_iban,
    validate_sa_national_id,
)
from manee.pii.models import EntityType, PIIMatch

# --- Egyptian National ID (14 digits) ---


def test_egyptian_national_id_valid_ascii_and_eastern_arabic() -> None:
    detector = MENAPIIDetector()
    text = (
        "الرقم القومي المصري 29901010112345، "
        "ورقم أخي بالأرقام العربية ٣٠٥٠٢٢٨٨٨٠٠١١٩ "
        "وتاريخ كبيس 29602292112345."
    )
    matches = detector.detect(text)
    eg_matches = [m for m in matches if m.entity_type == EntityType.EG_NATIONAL_ID]

    assert [m.text for m in eg_matches] == [
        "29901010112345",
        "٣٠٥٠٢٢٨٨٨٠٠١١٩",
        "29602292112345",
    ]
    assert eg_matches[0].metadata["governorate"] == "Cairo"
    assert eg_matches[1].metadata["governorate"] == "Abroad"
    assert eg_matches[2].metadata["governorate"] == "Giza"
    for m in eg_matches:
        assert text[m.start : m.end] == m.text


@pytest.mark.parametrize(
    "invalid_id",
    [
        "19901010112345",  # Invalid century (1)
        "49901010112345",  # Invalid century (4)
        "29913010112345",  # Invalid month (13)
        "29902300112345",  # Invalid day (Feb 30)
        "29902290112345",  # Invalid non-leap Feb 29 (1999)
        "29901010912345",  # Invalid governorate (09 not in official CAPMAS list)
        "29901012012345",  # Invalid governorate (20)
        "29901019912345",  # Invalid governorate (99)
        "39901010112345",  # Future birth year (2099)
        "29901010100005",  # All-zero sequence number
        "84729104829104",  # Random 14-digit number
    ],
)
def test_egyptian_national_id_rejects_invalid_numbers(invalid_id: str) -> None:
    assert validate_eg_national_id(invalid_id, reference_date=datetime.date(2026, 12, 24)) is None
    detector = MENAPIIDetector()
    matches = detector.detect(f"رقم الطلب {invalid_id} قيد المراجعة")
    assert all(m.entity_type != EntityType.EG_NATIONAL_ID for m in matches)


# --- Saudi National ID / Iqama (10 digits + Luhn) ---


def test_saudi_national_id_and_iqama_valid() -> None:
    detector = MENAPIIDetector()
    text = "رقم الهوية الوطنية 1023456781 ورقم الإقامة ٢٠٢٣٤٥٦٧٨٩."
    matches = detector.detect(text)

    by_type = {m.entity_type: m for m in matches}
    assert EntityType.SA_NATIONAL_ID in by_type
    assert by_type[EntityType.SA_NATIONAL_ID].text == "1023456781"
    assert EntityType.SA_IQAMA in by_type
    assert by_type[EntityType.SA_IQAMA].text == "٢٠٢٣٤٥٦٧٨٩"
    assert by_type[EntityType.SA_IQAMA].normalized_value == "2023456789"


@pytest.mark.parametrize(
    "invalid_sa",
    [
        "1023456782",  # Bad Luhn check digit
        "2023456780",  # Bad Luhn check digit
        "3023456787",  # Valid Luhn, invalid prefix (3)
        "9123456782",  # Invalid prefix (9)
        "2222222222",  # Repeated digit degenerate number
        "1234567890",  # Random 10-digit number
    ],
)
def test_saudi_id_rejects_invalid_checksums_and_prefixes(invalid_sa: str) -> None:
    assert validate_sa_national_id(invalid_sa) is None
    detector = MENAPIIDetector()
    matches = detector.detect(f"مرجع العملية {invalid_sa}")
    assert all(
        m.entity_type not in {EntityType.SA_NATIONAL_ID, EntityType.SA_IQAMA}
        for m in matches
    )


# --- UAE Emirates ID (784-YYYY-NNNNNNN-C + Luhn) ---


def test_uae_emirates_id_with_and_without_dashes_and_hindi_digits() -> None:
    detector = MENAPIIDetector()
    text = (
        "Emirates ID: 784-1992-1234567-4, "
        "compact 784199212345674, "
        "and Arabic ٧٨٤-١٩٩٢-١٢٣٤٥٦٧-٤"
    )
    matches = detector.detect(text)
    ae_matches = [m for m in matches if m.entity_type == EntityType.AE_EMIRATES_ID]

    assert [m.text for m in ae_matches] == [
        "784-1992-1234567-4",
        "784199212345674",
        "٧٨٤-١٩٩٢-١٢٣٤٥٦٧-٤",
    ]
    assert all(m.normalized_value == "784199212345674" for m in ae_matches)


@pytest.mark.parametrize(
    "invalid_ae",
    [
        "784199212345675",  # Bad Luhn
        "785199212345673",  # Wrong country prefix (785)
        "784209912345679",  # Future year
        "784199200000007",  # Zero serial
    ],
)
def test_uae_emirates_id_rejects_invalid(invalid_ae: str) -> None:
    assert validate_ae_emirates_id(invalid_ae, reference_date=datetime.date(2026, 12, 24)) is None
    detector = MENAPIIDetector()
    matches = detector.detect(f"ID {invalid_ae}")
    assert all(m.entity_type != EntityType.AE_EMIRATES_ID for m in matches)


# --- MENA IBANs (ISO 7064 Mod-97-10) ---


def test_mena_ibans_eg_sa_ae_valid() -> None:
    detector = MENAPIIDetector()
    text = (
        "Egypt: EG380019000500000000263180002 | "
        "Saudi: SA03 8000 0000 6080 1016 7519 | "
        "UAE: AE07 0331 2345 6789 0123 456 | "
        "Arabic digits: SA٠٣٨٠٠٠٠٠٠٠٦٠٨٠١٠١٦٧٥١٩"
    )
    matches = detector.detect(text)
    ibans = [m for m in matches if m.entity_type == EntityType.IBAN]

    assert len(ibans) == 4
    assert [m.metadata["country"] for m in ibans] == ["EG", "SA", "AE", "SA"]
    assert ibans[0].normalized_value == "EG380019000500000000263180002"
    assert ibans[1].normalized_value == "SA0380000000608010167519"
    assert ibans[2].normalized_value == "AE070331234567890123456"
    assert ibans[3].normalized_value == "SA0380000000608010167519"
    # Verify NO sub-matches (phones or national IDs) leaked out of IBAN digit runs
    assert len(matches) == 4


@pytest.mark.parametrize(
    "invalid_iban",
    [
        "EG390019000500000000263180002",  # Wrong Mod-97 checksum
        "SA0480000000608010167519",       # Wrong Mod-97 checksum
        "AE080331234567890123456",        # Wrong Mod-97 checksum
        "EG38001900050000000026318000",   # Wrong length (28 != 29)
        "SA03800000006080101675199",      # Wrong length (25 != 24)
        "AE07033123456789012345",         # Wrong length (22 != 23)
    ],
)
def test_mena_ibans_reject_invalid_mod97_or_length(invalid_iban: str) -> None:
    assert validate_mena_iban(invalid_iban) is None
    detector = MENAPIIDetector()
    matches = detector.detect(f"IBAN: {invalid_iban}")
    assert all(m.entity_type != EntityType.IBAN for m in matches)


# --- MENA Mobile Phones, Credit Cards, and Emails ---


def test_mena_mobile_phones_egypt_saudi_uae() -> None:
    detector = MENAPIIDetector()
    text = (
        "مصر +20 100 123 4567 و ٠١٢٣٤٥٦٧٨٩٠، "
        "السعودية +966 55 123 4567 و 0509876543، "
        "الإمارات +971 50 123 4567."
    )
    matches = detector.detect(text)
    phones = [m for m in matches if m.entity_type == EntityType.AR_PHONE]
    assert len(phones) == 5
    assert [m.text for m in phones] == [
        "+20 100 123 4567",
        "٠١٢٣٤٥٦٧٨٩٠",
        "+966 55 123 4567",
        "0509876543",
        "+971 50 123 4567",
    ]


def test_credit_cards_and_emails() -> None:
    detector = MENAPIIDetector()
    # 4532-0151-1283-0366 is a valid Luhn Visa test number; 4532-0151-1283-0367 is invalid
    assert luhn_checksum_valid("4532015112830366")
    assert not luhn_checksum_valid("4532015112830367")
    assert validate_credit_card("4532-0151-1283-0367") is None

    text = (
        "بطاقة صالحة 4532-0151-1283-0366 وبطاقة خاطئة 4532-0151-1283-0367 "
        "والبريد ahmed.ali@manee-ai.eg"
    )
    matches = detector.detect(text)
    cards = [m for m in matches if m.entity_type == EntityType.CREDIT_CARD]
    emails = [m for m in matches if m.entity_type == EntityType.EMAIL]

    assert [c.text for c in cards] == ["4532-0151-1283-0366"]
    assert cards[0].metadata["network"] == "visa"
    assert [e.text for e in emails] == ["ahmed.ali@manee-ai.eg"]


# --- Contextual Arabic Compound Names ---


def test_arabic_compound_names_and_diacritics() -> None:
    detector = MENAPIIDetector()
    cases = [
        ("مرحباً، اسمي أحمد عبد الرحمن السعيد ورقم هاتفي 01012345678", "أحمد عبد الرحمن السعيد"),
        ("الاسم: محمد بن سلمان آل سعود، الهوية 1023456781", "محمد بن سلمان آل سعود"),
        ("المواطن أبو بكر علي المصري مقيم في القاهرة", "أبو بكر علي المصري"),
        ("العميل مُحَمَّدٌ عبدُ اللهِ على تواصل معنا", "مُحَمَّدٌ عبدُ اللهِ"),
        ("العميل: نور الدين أبو زيد", "نور الدين أبو زيد"),
    ]
    for sentence, expected_name in cases:
        matches = detector.detect(sentence)
        names = [m for m in matches if m.entity_type == EntityType.AR_NAME]
        assert len(names) == 1, f"Expected 1 name in {sentence!r}, got {names}"
        assert names[0].text == expected_name
        assert sentence[names[0].start : names[0].end] == expected_name


def test_arabic_names_no_false_positives_on_prose() -> None:
    detector = MENAPIIDetector()
    benign_sentences = [
        "العميل يريد الاستفسار على رقم الحساب البنكي الخاص بالشركة.",
        "المواطن الكريم يرجى تحديث البيانات من خلال التطبيق.",
        "الموظف مسجل في النظام ويحتاج إلى دعم فني.",
        "العميل مقيم في الرياض منذ خمس سنوات.",
    ]
    for sentence in benign_sentences:
        matches = detector.detect(sentence)
        names = [m for m in matches if m.entity_type == EntityType.AR_NAME]
        assert names == [], f"Unexpected false positive in {sentence!r}: {names}"


# --- Conflict Resolver ---


def test_conflict_resolver_prefers_higher_confidence_and_longer_spans() -> None:
    c1 = PIIMatch(
        entity_type=EntityType.IBAN,
        start=0,
        end=29,
        text="EG380019000500000000263180002",
        normalized_value="EG380019000500000000263180002",
        confidence=0.99,
        detector="mena_iban",
    )
    c2 = PIIMatch(
        entity_type=EntityType.AR_PHONE,
        start=10,
        end=21,
        text="05000000002",
        normalized_value="05000000002",
        confidence=0.88,
        detector="mena_phone",
    )
    c3 = PIIMatch(
        entity_type=EntityType.EMAIL,
        start=35,
        end=50,
        text="user@domain.com",
        normalized_value="user@domain.com",
        confidence=0.96,
        detector="email",
    )

    resolved = resolve_conflicts([c2, c3, c1])
    assert resolved == [c1, c3]
    assert resolved[0].end <= resolved[1].start
