"""Unit tests for SecurePass password analysis and generation logic."""

from __future__ import annotations

import ast
import math
from pathlib import Path
import string

import pytest

from password_analyzer import (
    AMBIGUOUS_CHARACTERS,
    GENERATOR_SYMBOLS,
    analyze_characters,
    analyze_password,
    calculate_pool_size,
    check_common_password,
    estimate_pool_entropy,
    generate_secure_password,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_empty_password_analysis() -> None:
    result = analyze_password("")
    assert result.length == 0
    assert result.score == 0
    assert result.strength_label == "Empty"
    assert result.pool_size == 0
    assert result.estimated_entropy_bits == 0.0
    assert result.effective_entropy_bits == 0.0
    assert result.is_common_password is False
    assert result.detected_patterns == ()
    assert len(result.recommendations) >= 1


def test_character_breakdown_counts_all_categories() -> None:
    breakdown = analyze_characters("Ab1! é")
    assert breakdown.length == 6
    assert breakdown.lowercase == 1
    assert breakdown.uppercase == 1
    assert breakdown.digits == 1
    assert breakdown.symbols == 1
    assert breakdown.whitespace == 1
    assert breakdown.other_unicode == 1
    assert breakdown.active_categories == 4


def test_pool_size_and_entropy_formula() -> None:
    breakdown = analyze_characters("Ab1!")
    pool = calculate_pool_size(breakdown)
    assert pool == 26 + 26 + 10 + len(string.punctuation)
    expected_entropy = round(4 * math.log2(pool), 2)
    assert estimate_pool_entropy(4, pool) == expected_entropy


@pytest.mark.parametrize(
    "weak_pw",
    [
        "password",
        "PASSWORD",
        "123456",
        "P@ssw0rd",
        "P@ssw0rd2024!",
        "!!admin123",
    ],
)
def test_common_password_and_leet_variants_detected(weak_pw: str) -> None:
    is_common, reason = check_common_password(weak_pw)
    assert is_common is True
    assert reason is not None

    analysis = analyze_password(weak_pw)
    assert analysis.is_common_password is True
    assert analysis.score <= 24
    assert analysis.strength_label == "Very Weak"


def test_pattern_detection_catches_predictable_structures() -> None:
    analysis = analyze_password("aaa123qwerty2025")
    patterns_joined = " ".join(analysis.detected_patterns).lower()
    assert "repeated" in patterns_joined
    assert "sequential" in patterns_joined
    assert "keyboard walk" in patterns_joined
    assert "year" in patterns_joined
    assert analysis.effective_entropy_bits < analysis.estimated_entropy_bits


def test_strong_random_password_scores_high() -> None:
    generated = generate_secure_password(length=20)
    analysis = analyze_password(generated)
    assert analysis.length == 20
    assert analysis.is_common_password is False
    assert analysis.score >= 85
    assert analysis.strength_label == "Very Strong"
    assert analysis.estimated_entropy_bits > 100


def test_entropy_limitations_always_included() -> None:
    weak = analyze_password("Summer2024!")
    assert len(weak.entropy_limitations) >= 3
    assert any("uniformly at random" in note for note in weak.entropy_limitations)


def test_recommendations_tailored_to_missing_classes() -> None:
    analysis = analyze_password("justlowercasewords")
    joined = " ".join(analysis.recommendations).lower()
    assert "uppercase" in joined
    assert "digits" in joined
    assert "symbols" in joined


def test_generate_secure_password_enforces_constraints() -> None:
    pw = generate_secure_password(
        length=16,
        use_lowercase=True,
        use_uppercase=True,
        use_digits=True,
        use_symbols=True,
    )
    assert len(pw) == 16
    assert any(ch.islower() for ch in pw)
    assert any(ch.isupper() for ch in pw)
    assert any(ch.isdigit() for ch in pw)
    assert any(ch in GENERATOR_SYMBOLS for ch in pw)


def test_generate_secure_password_excludes_ambiguous_characters() -> None:
    for _ in range(15):
        pw = generate_secure_password(length=32, exclude_ambiguous=True)
        assert not any(ch in AMBIGUOUS_CHARACTERS for ch in pw)


def test_generate_secure_password_validation_errors() -> None:
    with pytest.raises(ValueError, match="between 4 and 128"):
        generate_secure_password(length=3)

    with pytest.raises(ValueError, match="between 4 and 128"):
        generate_secure_password(length=200)

    with pytest.raises(ValueError, match="at least one character category"):
        generate_secure_password(
            length=12,
            use_lowercase=False,
            use_uppercase=False,
            use_digits=False,
            use_symbols=False,
        )


def test_generate_secure_password_uses_unpredictable_outputs() -> None:
    samples = {generate_secure_password(length=16) for _ in range(20)}
    assert len(samples) == 20


def test_privacy_no_network_or_insecure_random_imports() -> None:
    """Verify neither analyzer nor UI imports network modules or stdlib random."""
    forbidden_modules = {
        "random",
        "requests",
        "urllib",
        "urllib3",
        "httpx",
        "aiohttp",
        "http",
        "socket",
        "logging",
    }
    for filename in ("password_analyzer.py", "app.py"):
        tree = ast.parse((PROJECT_ROOT / filename).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    assert top_mod not in forbidden_modules, (
                        f"Forbidden import '{alias.name}' found in {filename}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_mod = node.module.split(".")[0]
                assert top_mod not in forbidden_modules, (
                    f"Forbidden import '{node.module}' found in {filename}"
                )
