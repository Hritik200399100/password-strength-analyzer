"""Core password analysis: length, complexity, patterns, entropy, crack time."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field, asdict
from functools import lru_cache
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "10k-most-common.txt"

# Assumed attacker speed: 10 billion guesses/second, roughly a GPU rig
# attacking a fast, unsalted hash (offline attack).
GUESSES_PER_SECOND = 1e10

# Runs of characters that make a password predictable (forwards or backwards).
SEQUENCE_SOURCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

# Common "leet speak" substitutions attackers try automatically.
LEET_MAP = str.maketrans(
    {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"}
)

SECONDS_PER_YEAR = 31_557_600


@dataclass
class AnalysisResult:
    score: int
    rating: str
    length: int
    entropy_bits: float
    crack_time: str
    is_common: bool
    feedback: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@lru_cache(maxsize=4)
def load_wordlist(path: str | None = None) -> frozenset[str]:
    """Load a newline-separated list of common passwords (lowercased)."""
    file_path = Path(path) if path else DATA_FILE
    try:
        with open(file_path, encoding="utf-8", errors="ignore") as f:
            return frozenset(line.strip().lower() for line in f if line.strip())
    except FileNotFoundError:
        return frozenset()


def charset_size(password: str) -> int:
    """Size of the character pool the password draws from."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 33
    return pool


def has_sequence(password: str, run: int = 4) -> bool:
    """True if `run` characters in a row come from a sequence (abcd, 1234, qwer)."""
    pw = password.lower()
    for source in SEQUENCE_SOURCES:
        for text in (source, source[::-1]):
            for i in range(len(text) - run + 1):
                if text[i:i + run] in pw:
                    return True
    return False


def _candidate_base_words(password: str) -> set[str]:
    """Plausible 'root words' behind a password, undoing common tricks:
    P@ssw0rd1 -> password (leet speak + trailing digits/symbols)."""
    lower = password.lower()
    stripped = re.sub(r"[^a-z]+$", "", lower)  # drop trailing digits/symbols
    candidates = {
        lower,
        lower.translate(LEET_MAP),
        re.sub(r"[^a-z]+$", "", lower.translate(LEET_MAP)),
        stripped.translate(LEET_MAP),
    }
    return {c for c in candidates if c}


def matches_wordlist(password: str, wordlist: frozenset[str]) -> tuple[bool, bool]:
    """Return (exact_match, variation_match) against the wordlist."""
    exact = password.lower() in wordlist
    if exact:
        return True, False
    variation = any(c in wordlist for c in _candidate_base_words(password))
    return False, variation


def entropy_bits(password: str) -> float:
    """Naive entropy upper bound: length * log2(character pool size)."""
    pool = charset_size(password)
    return len(password) * math.log2(pool) if pool else 0.0


def effective_entropy(password: str, wordlist: frozenset[str]) -> tuple[float, bool, list[str]]:
    """Entropy after penalising patterns an attacker would exploit.

    Returns (bits, is_common, feedback_notes)."""
    notes: list[str] = []
    exact, variation = matches_wordlist(password, wordlist)
    list_bits = math.log2(len(wordlist)) if wordlist else 13.0

    if exact:
        notes.append("This is one of the most common passwords. Attackers try it first!")
        return list_bits, True, notes
    if variation:
        notes.append("This is a common password with predictable tweaks "
                     "(capitals, number/symbol swaps, or digits on the end).")
        return list_bits + 10, True, notes  # +10 bits for the tweaks

    bits = entropy_bits(password)
    per_char = math.log2(charset_size(password)) if charset_size(password) else 0

    for match in re.finditer(r"(.)\1{2,}", password):
        bits -= (len(match.group(0)) - 1) * per_char
        notes.append("Avoid repeated characters (like 'aaa' or '111').")
    if has_sequence(password):
        bits -= 4 * per_char
        notes.append("Avoid sequences like 'abcd', '1234', or 'qwer'.")
    if re.fullmatch(r"[A-Za-z]+\d{1,4}", password):
        bits -= 6
        notes.append("Word + digits at the end is a very predictable pattern.")

    return max(bits, 0.0), False, notes


def format_duration(seconds: float) -> str:
    """Human-friendly time span."""
    if seconds < 1:
        return "instantly"
    years = seconds / SECONDS_PER_YEAR
    if years >= 1e9:
        return "over a billion years"
    if years >= 1e6:
        return f"{years / 1e6:.1f} million years"
    if years >= 1000:
        return f"{years:,.0f} years"
    for unit, size in (("year", SECONDS_PER_YEAR), ("day", 86400),
                       ("hour", 3600), ("minute", 60), ("second", 1)):
        if seconds >= size:
            value = round(seconds / size)
            return f"{value} {unit}{'' if value == 1 else 's'}"
    return "instantly"


def crack_time_seconds(bits: float, guesses_per_second: float = GUESSES_PER_SECOND) -> float:
    """Average time to guess: half the keyspace."""
    return (2 ** bits) / 2 / guesses_per_second


def rating_for(score: int) -> str:
    if score < 30:
        return "VERY WEAK"
    if score < 50:
        return "WEAK"
    if score < 70:
        return "MEDIUM"
    if score < 90:
        return "STRONG"
    return "VERY STRONG"


def analyze(password: str, wordlist: frozenset[str] | None = None) -> AnalysisResult:
    """Analyze a password and return score, rating, entropy, crack time, tips."""
    if wordlist is None:
        wordlist = load_wordlist()

    feedback: list[str] = []
    length = len(password)

    if length < 8:
        feedback.append("Too short: use at least 12 characters.")
    elif length < 12:
        feedback.append("Okay length, but 12+ characters is much safer.")

    for pattern, tip in (
        (r"[a-z]", "Add lowercase letters."),
        (r"[A-Z]", "Add uppercase letters."),
        (r"\d", "Add numbers."),
        (r"[^A-Za-z0-9]", "Add symbols (e.g. !@#$%)."),
    ):
        if not re.search(pattern, password):
            feedback.append(tip)

    bits, is_common, notes = effective_entropy(password, wordlist)
    feedback.extend(dict.fromkeys(notes))  # de-duplicate, keep order

    # 80 bits of effective entropy = full marks.
    score = max(0, min(100, round(bits / 80 * 100)))

    return AnalysisResult(
        score=score,
        rating=rating_for(score),
        length=length,
        entropy_bits=round(bits, 1),
        crack_time=format_duration(crack_time_seconds(bits)),
        is_common=is_common,
        feedback=feedback,
    )
