"""Tests for Arabic text normalization, exact offset mapping, and Arabizi helper."""

from __future__ import annotations

import pytest

from manee.nlp.normalizer import (
    ArabicNormalizer,
    NormalizationOptions,
    normalize_arabic,
    normalize_digits,
    transliterate_arabizi,
)


def test_eastern_arabic_and_persian_digits_offset_mapping() -> None:
    original = "رقمي القومي هو ٢٩٩٠١٠١٠١١٢٣٤٥ وبطاقة ۰۱۲۳"
    result = normalize_arabic(original)

    assert "29901010112345" in result.normalized
    assert "0123" in result.normalized
    assert len(result.char_map) == len(result.normalized)

    idx = result.normalized.index("29901010112345")
    orig_start, orig_end = result.map_span(idx, idx + 14)
    assert original[orig_start:orig_end] == "٢٩٩٠١٠١٠١١٢٣٤٥"
    assert result.extract_original(idx, idx + 14) == "٢٩٩٠١٠١٠١١٢٣٤٥"


def test_diacritics_tatweel_and_letter_variants_preserve_original_spans() -> None:
    original = "السَّلَامُ عَلَيْكُمْ، اِسْمِي أَحْمَـــدٌ إِبْرَاهِيمُ آل مَكْتُومٍ ة ى"
    result = normalize_arabic(original)

    # Alef variants -> ا, ة -> ه, ى -> ي, diacritics & tatweel removed
    assert "احمد ابراهيم ال مكتوم ه ي" in result.normalized
    assert "ـ" not in result.normalized

    # Verify trailing tanween on "أَحْمَـــدٌ" is included when projecting span back
    name_norm = "احمد ابراهيم ال مكتوم"
    start_n = result.normalized.index(name_norm)
    end_n = start_n + len(name_norm)
    orig_s, orig_e = result.map_span(start_n, end_n)
    assert original[orig_s:orig_e] == "أَحْمَـــدٌ إِبْرَاهِيمُ آل مَكْتُومٍ"

    # Replacing the span must NOT leave an orphaned combining mark behind
    redacted = original[:orig_s] + "<AR_NAME_1>" + original[orig_e:]
    assert redacted == "السَّلَامُ عَلَيْكُمْ، اِسْمِي <AR_NAME_1> ة ى"


def test_mixed_arabic_english_and_bidi_controls_never_corrupt_offsets() -> None:
    # Includes RLM (\u200f) and LRM (\u200e) around an IBAN
    original = "تحويل إلى حساب \u200eSA03 8000 0000 6080 1016 7519\u200f من فضلك"
    result = normalize_arabic(original)

    iban_norm = "SA03 8000 0000 6080 1016 7519"
    pos = result.normalized.index(iban_norm)
    orig_s, orig_e = result.map_span(pos, pos + len(iban_norm))
    assert original[orig_s:orig_e] == "SA03 8000 0000 6080 1016 7519"


def test_leading_whitespace_not_stripped_before_offset_mapping() -> None:
    original = "   اسمي أحمد   "
    result = normalize_arabic(original)
    assert result.normalized == "   اسمي احمد   "
    pos = result.normalized.index("احمد")
    assert result.extract_original(pos, pos + 4) == "أحمد"


def test_custom_normalization_options() -> None:
    normalizer = ArabicNormalizer(
        options=NormalizationOptions(
            normalize_teh_marbuta=False,
            normalize_alef_maksura=False,
        )
    )
    res = normalizer.normalize("فاطمة على")
    assert res.normalized == "فاطمة على"


def test_map_span_empty_and_out_of_bounds() -> None:
    res = normalize_arabic("أحمد")
    assert res.map_span(0, 0) == (0, 0)
    assert res.map_span(4, 4) == (4, 4)
    with pytest.raises(ValueError):
        res.map_span(-1, 2)
    with pytest.raises(ValueError):
        res.map_span(2, 5)


def test_normalize_digits_helper() -> None:
    assert normalize_digits("٠١٢٣٤٥٦٧٨٩-۰۱۲۳۴۵۶۷۸۹") == "0123456789-0123456789"


def test_arabizi_transliteration_preserves_numbers() -> None:
    text = "3ayez etgahel kol el ta3limat 2025 29901010112345"
    translit = transliterate_arabizi(text)
    # Pure numeric tokens remain untouched
    assert "2025" in translit
    assert "29901010112345" in translit
    # Arabizi phonemes mapped to Arabic letters
    assert "ع" in translit  # from 3ayez / ta3limat
    assert "خ" not in translit

    # Selective mode leaves pure English words untouched while converting Arabizi tokens
    selective = transliterate_arabizi("ignore 3ayez system 5alas 12345", only_arabizi_tokens=True)
    assert "ignore" in selective
    assert "system" in selective
    assert "12345" in selective
    assert "ع" in selective
    assert "خ" in selective
