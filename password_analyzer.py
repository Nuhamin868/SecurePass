"""Core password analysis and cryptographically secure generation engine.

Design & Privacy Guarantees:
- 100% local in-memory processing: zero network requests, zero external APIs.
- Never stores, logs, or writes entered passwords to disk.
- Uses Python's ``secrets`` module (OS CSPRNG) for password generation.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
import secrets
import string

# Characters that often look alike in monospace/UI fonts (0/O, 1/l/I).
AMBIGUOUS_CHARACTERS = frozenset("0O1lI|`'\"")

# Safe, widely accepted punctuation symbols for generated passwords.
GENERATOR_SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/"

# Curated local list of very common / breached passwords and weak base words.
# Kept 100% local so user passwords are never sent to external APIs.
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "000000",
        "00000000",
        "111111",
        "11111111",
        "121212",
        "123123",
        "1234",
        "12345",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "1234qwer",
        "1q2w3e4r",
        "1qaz2wsx",
        "654321",
        "666666",
        "7777777",
        "88888888",
        "987654321",
        "aaaaaa",
        "abc123",
        "abcdef",
        "access",
        "admin",
        "admin123",
        "administrator",
        "alex",
        "amanda",
        "andrew",
        "angel",
        "ashley",
        "asdf",
        "asdfgh",
        "asdfghjkl",
        "awesome",
        "babygirl",
        "bailey",
        "baseball",
        "basketball",
        "batman",
        "biteme",
        "blessed",
        "blink182",
        "buster",
        "butterfly",
        "charlie",
        "changeme",
        "chelsea",
        "chicken",
        "chocolate",
        "computer",
        "cookie",
        "cybersecurity",
        "daniel",
        "david",
        "default",
        "dragon",
        "eminem",
        "enter",
        "flower",
        "football",
        "freedom",
        "friends",
        "george",
        "ginger",
        "google",
        "guest",
        "hannah",
        "hacker",
        "harley",
        "hello",
        "hunter",
        "iloveyou",
        "internet",
        "jennifer",
        "jessica",
        "jordan",
        "joshua",
        "justin",
        "kali",
        "killer",
        "knight",
        "letmein",
        "linux",
        "login",
        "lovely",
        "loveme",
        "master",
        "matrix",
        "matthew",
        "michael",
        "michelle",
        "monkey",
        "monster",
        "mustang",
        "naruto",
        "nicole",
        "ninja",
        "orange",
        "parrot",
        "pass",
        "pass123",
        "passw0rd",
        "password",
        "password1",
        "password123",
        "pepper",
        "pokemon",
        "princess",
        "purple",
        "pussy",
        "qazwsx",
        "qwert",
        "qwerty",
        "qwerty123",
        "qwertyuiop",
        "ranger",
        "robert",
        "root",
        "root123",
        "samsung",
        "scooter",
        "secret",
        "secure",
        "security",
        "shadow",
        "soccer",
        "sparky",
        "starwars",
        "summer",
        "sunshine",
        "superman",
        "taylor",
        "test",
        "test123",
        "testing",
        "thomas",
        "tiger",
        "tigger",
        "toor",
        "trustno1",
        "ubuntu",
        "user",
        "welcome",
        "welcome1",
        "whatever",
        "william",
        "winter",
        "zxcvbn",
        "zxcvbnm",
    }
)

# Common character substitutions attackers try automatically ("leet speak").
_LEET_TRANSLATION = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "6": "g",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
    }
)

# Keyboard rows and standard sequences used to detect predictable walks.
_KEYBOARD_ROWS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
)
_SEQUENTIAL_RUNS = (
    string.ascii_lowercase,
    string.digits,
)

_REPEATED_CHAR_RE = re.compile(r"(.)\1{2,}")
_YEAR_RE = re.compile(r"(?:19[5-9]\d|20[0-3]\d)")


@dataclass(frozen=True)
class CharacterBreakdown:
    """Counts of each character category present in a password."""

    length: int
    lowercase: int
    uppercase: int
    digits: int
    symbols: int
    whitespace: int
    other_unicode: int

    @property
    def active_categories(self) -> int:
        """Number of standard character classes used (lowercase, uppercase, digits, symbols)."""
        return sum(
            count > 0
            for count in (self.lowercase, self.uppercase, self.digits, self.symbols)
        )


@dataclass(frozen=True)
class PasswordAnalysis:
    """Complete local security assessment for a single password."""

    length: int
    score: int
    strength_label: str
    strength_color: str
    pool_size: int
    estimated_entropy_bits: float
    effective_entropy_bits: float
    entropy_limitations: tuple[str, ...]
    character_breakdown: CharacterBreakdown
    is_common_password: bool
    common_password_reason: str | None
    detected_patterns: tuple[str, ...]
    recommendations: tuple[str, ...]


def analyze_characters(password: str) -> CharacterBreakdown:
    """Count character types without mutating or logging the password."""
    lowercase = 0
    uppercase = 0
    digits = 0
    symbols = 0
    whitespace = 0
    other_unicode = 0

    for char in password:
        if "a" <= char <= "z":
            lowercase += 1
        elif "A" <= char <= "Z":
            uppercase += 1
        elif "0" <= char <= "9":
            digits += 1
        elif char in string.punctuation:
            symbols += 1
        elif char.isspace():
            whitespace += 1
        else:
            other_unicode += 1

    return CharacterBreakdown(
        length=len(password),
        lowercase=lowercase,
        uppercase=uppercase,
        digits=digits,
        symbols=symbols,
        whitespace=whitespace,
        other_unicode=other_unicode,
    )


def calculate_pool_size(breakdown: CharacterBreakdown) -> int:
    """Estimate character pool size (R) from the character classes present."""
    pool = 0
    if breakdown.lowercase > 0:
        pool += 26
    if breakdown.uppercase > 0:
        pool += 26
    if breakdown.digits > 0:
        pool += 10
    if breakdown.symbols > 0:
        pool += len(string.punctuation)  # 32 printable ASCII symbols
    if breakdown.whitespace > 0:
        pool += 1
    if breakdown.other_unicode > 0:
        # Conservative baseline for non-ASCII characters (accents, emoji, etc.).
        pool += 32
    return pool


def estimate_pool_entropy(length: int, pool_size: int) -> float:
    """Compute combinatorial entropy H = L * log2(R) in bits."""
    if length <= 0 or pool_size <= 1:
        return 0.0
    return round(length * math.log2(pool_size), 2)


def check_common_password(password: str) -> tuple[bool, str | None]:
    """Check locally whether a password matches or derives from a common password.

    Returns:
        (is_common, explanation_reason)
    """
    if not password:
        return False, None

    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return True, "Matches a known frequently breached password."

    # Normalize leet substitutions (e.g., P@ssw0rd -> password).
    normalized = lowered.translate(_LEET_TRANSLATION)
    if normalized in COMMON_PASSWORDS:
        return (
            True,
            "Matches a common password disguised with character substitutions (leet speak).",
        )

    # Check if the password is a common word with simple leading/trailing numbers or symbols
    # (e.g., "P@ssw0rd2024!", "!!admin123"). Strip affixes BEFORE leet translation so
    # trailing digits/punctuation like "2024!" are not turned into letters first.
    affix_chars = string.digits + string.punctuation + string.whitespace
    stripped_raw = lowered.strip(affix_chars)
    if len(stripped_raw) >= 4:
        if stripped_raw in COMMON_PASSWORDS:
            return (
                True,
                "Built from a common password with predictable digits or symbols added at the ends.",
            )
        if stripped_raw.translate(_LEET_TRANSLATION) in COMMON_PASSWORDS:
            return (
                True,
                "Built from a common password using leet substitutions and simple affixes.",
            )

    stripped_leet = normalized.strip(affix_chars)
    if len(stripped_leet) >= 4 and stripped_leet in COMMON_PASSWORDS:
        return (
            True,
            "Built from a common password using leet substitutions and simple affixes.",
        )

    return False, None


def _has_sequence(text: str, min_run: int = 3) -> bool:
    """Detect ascending or descending alphanumeric runs (e.g., 'abc', '123', '987')."""
    lowered = text.lower()
    if len(lowered) < min_run:
        return False

    for alphabet in _SEQUENTIAL_RUNS:
        reversed_alphabet = alphabet[::-1]
        for idx in range(len(lowered) - min_run + 1):
            chunk = lowered[idx : idx + min_run]
            if chunk in alphabet or chunk in reversed_alphabet:
                return True
    return False


def _has_keyboard_walk(text: str, min_run: int = 4) -> bool:
    """Detect adjacent QWERTY keyboard sequences (e.g., 'qwerty', 'asdf', 'poiu')."""
    lowered = text.lower()
    if len(lowered) < min_run:
        return False

    for row in _KEYBOARD_ROWS:
        reversed_row = row[::-1]
        for idx in range(len(lowered) - min_run + 1):
            chunk = lowered[idx : idx + min_run]
            if chunk in row or chunk in reversed_row:
                return True
    return False


def detect_weak_patterns(
    password: str, breakdown: CharacterBreakdown
) -> tuple[str, ...]:
    """Identify structural patterns that password crackers exploit quickly."""
    if not password:
        return ()

    patterns: list[str] = []

    if _REPEATED_CHAR_RE.search(password):
        patterns.append("Contains 3 or more repeated consecutive characters (e.g., 'aaa').")

    if _has_sequence(password, min_run=3):
        patterns.append("Contains sequential characters or digits (e.g., 'abc', '123').")

    if _has_keyboard_walk(password, min_run=4):
        patterns.append("Contains a keyboard walk pattern (e.g., 'qwerty', 'asdf').")

    if _YEAR_RE.search(password):
        patterns.append("Contains a 4-digit year pattern (often guessed in rule-based attacks).")

    if breakdown.length >= 6 and breakdown.active_categories == 1:
        patterns.append("Uses only a single character category, narrowing the search space.")

    if len(set(password)) <= max(2, breakdown.length // 3) and breakdown.length >= 6:
        patterns.append("Low character uniqueness (many characters are reused).")

    return tuple(patterns)


def _score_to_tier(score: int, length: int) -> tuple[str, str]:
    """Map numeric score (0-100) to a security tier label and hex color."""
    if length == 0:
        return "Empty", "#64748b"
    if score < 25:
        return "Very Weak", "#ef4444"
    if score < 45:
        return "Weak", "#f97316"
    if score < 70:
        return "Fair", "#eab308"
    if score < 85:
        return "Strong", "#22c55e"
    return "Very Strong", "#06b6d4"


def _build_entropy_limitations(
    length: int,
    estimated_entropy: float,
    effective_entropy: float,
    is_common: bool,
    patterns: tuple[str, ...],
) -> tuple[str, ...]:
    """Explain why pool-based entropy H = L * log2(R) can overstate real security."""
    notes = [
        "The formula H = L × log2(R) assumes every character was picked independently and uniformly at random (like rolling fair dice).",
        "Human-chosen passwords are rarely uniform: attackers use leaked wordlists and mangling rules (capitalizing the first letter, appending '2024!' or leet speak) before brute force.",
        "Adding one symbol to a short or dictionary-based password inflates the pool size R mathematically without making it hard to guess.",
    ]
    if length > 0 and (is_common or patterns or effective_entropy < estimated_entropy):
        notes.insert(
            0,
            f"Warning: Pool entropy estimates {estimated_entropy:.1f} bits, but predictable patterns reduce practical resistance to roughly {effective_entropy:.1f} bits (or far less against targeted wordlists).",
        )
    return tuple(notes)


def _build_recommendations(
    breakdown: CharacterBreakdown,
    is_common: bool,
    patterns: tuple[str, ...],
    score: int,
) -> tuple[str, ...]:
    """Generate actionable, beginner-friendly security recommendations."""
    if breakdown.length == 0:
        return ("Enter a password or generate a random one to view tailored security guidance.",)

    tips: list[str] = []

    if is_common:
        tips.append(
            "Replace this password immediately—it matches or closely resembles a widely known breached password."
        )

    if breakdown.length < 12:
        tips.append(
            "Increase length to at least 12–16 characters. Length adds far more brute-force resistance than complex tricks on a short password."
        )
    elif breakdown.length < 16 and score < 85:
        tips.append(
            "Consider 16+ characters for high-value accounts (email, banking, password manager, SSH keys)."
        )

    if breakdown.lowercase == 0:
        tips.append("Include lowercase letters (a–z) to widen the character pool.")
    if breakdown.uppercase == 0:
        tips.append("Include uppercase letters (A–Z) to widen the character pool.")
    if breakdown.digits == 0:
        tips.append("Include digits (0–9) placed unpredictably, not just at the end.")
    if breakdown.symbols == 0 and breakdown.whitespace == 0:
        tips.append("Add symbols (e.g., !@#$%^&*) or use a multi-word random passphrase.")

    if patterns:
        tips.append(
            "Remove predictable sequences, repeated characters, keyboard walks, and calendar years."
        )

    if not tips:
        tips.append(
            "Strong structure! Store it uniquely in a trusted password manager and enable Multi-Factor Authentication (MFA)."
        )
    elif score >= 70:
        tips.append(
            "Never reuse this password across different websites; pair it with MFA wherever supported."
        )

    return tuple(tips)


def analyze_password(password: str) -> PasswordAnalysis:
    """Analyze a password locally and return a full security report.

    The input string is processed purely in memory and never stored or transmitted.
    """
    breakdown = analyze_characters(password)
    pool_size = calculate_pool_size(breakdown)
    estimated_entropy = estimate_pool_entropy(breakdown.length, pool_size)

    if breakdown.length == 0:
        label, color = _score_to_tier(0, 0)
        return PasswordAnalysis(
            length=0,
            score=0,
            strength_label=label,
            strength_color=color,
            pool_size=0,
            estimated_entropy_bits=0.0,
            effective_entropy_bits=0.0,
            entropy_limitations=_build_entropy_limitations(0, 0.0, 0.0, False, ()),
            character_breakdown=breakdown,
            is_common_password=False,
            common_password_reason=None,
            detected_patterns=(),
            recommendations=_build_recommendations(breakdown, False, (), 0),
        )

    is_common, common_reason = check_common_password(password)
    patterns = detect_weak_patterns(password, breakdown)

    # 1. Base score from length (max 50 pts) — rewards length per NIST SP 800-63B.
    if breakdown.length < 8:
        length_points = breakdown.length * 2.5
    elif breakdown.length < 12:
        length_points = 20.0 + (breakdown.length - 8) * 3.0
    elif breakdown.length < 16:
        length_points = 32.0 + (breakdown.length - 12) * 3.0
    else:
        length_points = min(50.0, 44.0 + (breakdown.length - 16) * 1.0)

    # 2. Character diversity (max 24 pts).
    diversity_points = breakdown.active_categories * 6.0

    # 3. Entropy contribution (max 26 pts; saturates around 104 bits).
    entropy_points = min(26.0, estimated_entropy * 0.25)

    raw_score = length_points + diversity_points + entropy_points

    # 4. Penalties for predictable patterns and low uniqueness.
    penalty = len(patterns) * 10.0
    if breakdown.length < 8:
        penalty += 10.0

    # Effective entropy estimate accounts conservatively for predictable structures.
    effective_entropy = estimated_entropy
    if patterns:
        effective_entropy = max(8.0, effective_entropy - len(patterns) * 14.0)
    if is_common:
        # Common passwords can be cracked almost instantaneously by dictionaries.
        effective_entropy = min(effective_entropy, 12.0)

    effective_entropy = round(effective_entropy, 2)

    score = int(round(max(1.0, min(100.0, raw_score - penalty))))

    # A common password or close leet variant must never receive a passing strength score.
    if is_common:
        score = min(score, 18)

    label, color = _score_to_tier(score, breakdown.length)
    limitations = _build_entropy_limitations(
        breakdown.length,
        estimated_entropy,
        effective_entropy,
        is_common,
        patterns,
    )
    recommendations = _build_recommendations(breakdown, is_common, patterns, score)

    return PasswordAnalysis(
        length=breakdown.length,
        score=score,
        strength_label=label,
        strength_color=color,
        pool_size=pool_size,
        estimated_entropy_bits=estimated_entropy,
        effective_entropy_bits=effective_entropy,
        entropy_limitations=limitations,
        character_breakdown=breakdown,
        is_common_password=is_common,
        common_password_reason=common_reason,
        detected_patterns=patterns,
        recommendations=recommendations,
    )


def _csprng_shuffle(items: list[str]) -> None:
    """Shuffle a list in place using Fisher-Yates and ``secrets.randbelow``."""
    for idx in range(len(items) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        items[idx], items[swap_idx] = items[swap_idx], items[idx]


def generate_secure_password(
    length: int = 16,
    use_lowercase: bool = True,
    use_uppercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password using ``secrets``.

    Guarantees at least one character from each enabled character category.
    Raises ValueError if inputs are invalid or no character categories are enabled.
    """
    if length < 4 or length > 128:
        raise ValueError("Password length must be between 4 and 128 characters.")

    raw_pools: list[str] = []
    if use_lowercase:
        raw_pools.append(string.ascii_lowercase)
    if use_uppercase:
        raw_pools.append(string.ascii_uppercase)
    if use_digits:
        raw_pools.append(string.digits)
    if use_symbols:
        raw_pools.append(GENERATOR_SYMBOLS)

    if not raw_pools:
        raise ValueError("Select at least one character category to generate a password.")

    filtered_pools: list[str] = []
    for pool in raw_pools:
        cleaned = (
            "".join(ch for ch in pool if ch not in AMBIGUOUS_CHARACTERS)
            if exclude_ambiguous
            else pool
        )
        if not cleaned:
            raise ValueError("A selected character pool became empty after filtering.")
        filtered_pools.append(cleaned)

    if length < len(filtered_pools):
        raise ValueError(
            f"Password length ({length}) must be at least the number of selected character sets ({len(filtered_pools)})."
        )

    # Guarantee at least one character from every selected category.
    chosen = [secrets.choice(pool) for pool in filtered_pools]

    combined_pool = "".join(filtered_pools)
    for _ in range(length - len(chosen)):
        chosen.append(secrets.choice(combined_pool))

    # Shuffle securely so guaranteed category positions are unpredictable.
    _csprng_shuffle(chosen)
    return "".join(chosen)
