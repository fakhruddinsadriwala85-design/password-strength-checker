"""strength.py: rates a password the way an attacker would try to guess it.

Done for you: loading the practice files, spotting common words, keyboard rows, repeats, years and
breached passwords, turning bits into a time, and analyse(), which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

DATA = Path(__file__).resolve().parent / 'data'

POLICY = {
    'min_length': 12,          # characters
    'need_lower': True,        # a to z
    'need_upper': True,        # A to Z
    'need_digit': True,        # 0 to 9
    'need_symbol': True,       # anything else, such as ! # @ or a space
    'passphrase_length': 20,   # a password this long does not need the four kinds above
}

# Guesses a second: offline is about one graphics card against a fast hash such as MD5; online is a login
# form that locks the account for 15 minutes after 5 wrong tries (20 tries an hour).
RATES = {'offline': 1e11, 'online': 20 / 3600}

CLASSES = [(80, 'Exceptional'), (60, 'Strong'), (40, 'Moderate'), (0, 'Weak')]


@dataclass
class Match:
    """One part of a password and how many guesses that part costs an attacker."""
    start: int                 # index of its first character
    end: int                   # index just after its last character, as in password[start:end]
    kind: str                  # word, sequence, repeat, keyboard, year, breached or brute force
    guesses: float
    detail: str = ''           # for example 'swapped' when a word had look-alike symbols in it


@dataclass
class Report:
    """What analyse() found. It never keeps the password itself."""
    length: int
    charset_bits: float
    bits: float
    strength: str
    breached: bool
    problems: list[str]
    parts: list[Match]
    advice: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------ practice files (done)
def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')]


def load_ranked(path: Path) -> dict[str, int]:
    """{entry: rank}: the first line is rank 1, the most likely guess."""
    ranked: dict[str, int] = {}
    for rank, entry in enumerate(_lines(path), 1):
        ranked.setdefault(entry, rank)
    return ranked


WORDS = load_ranked(DATA / 'common-words.txt')
BREACHED = load_ranked(DATA / 'breached-sample.txt')


def char_kind(ch: str) -> tuple[str, int]:
    """The kind of one character and how many characters that kind has."""
    if 'a' <= ch <= 'z':
        return 'lower', 26
    if 'A' <= ch <= 'Z':
        return 'upper', 26
    if '0' <= ch <= '9':
        return 'digit', 10
    if ' ' <= ch <= '~':
        return 'symbol', 33
    return 'other', 100        # letters and signs beyond plain ASCII, such as é or ₹


# ------------------------------------------------------------------------------ TODO 1: the policy
def check_policy(password: str, username: str = '', policy: dict = POLICY) -> list[str]:
    """Check password length, character types and username usage."""
    problems = []

    if len(password) < policy['min_length']:
        problems.append(
            f"Use at least {policy['min_length']} characters."
        )

    if username and username.casefold() in password.casefold():
        problems.append("Do not include your username in the password.")

    if len(password) < policy['passphrase_length']:
        if policy['need_lower'] and not any('a' <= ch <= 'z' for ch in password):
            problems.append("Add at least one lowercase letter.")

        if policy['need_upper'] and not any('A' <= ch <= 'Z' for ch in password):
            problems.append("Add at least one uppercase letter.")

        if policy['need_digit'] and not any('0' <= ch <= '9' for ch in password):
            problems.append("Add at least one digit.")

        if policy['need_symbol'] and not any(
            char_kind(ch)[0] in ('symbol', 'other') for ch in password
        ):
            problems.append("Add at least one special character.")

    return problems


# ------------------------------------------------------------------------------ TODO 2: the naive estimate
def charset_bits(password: str) -> float:
    """Calculate the naive character-set entropy in bits."""
    if not password:
        return 0.0

    used_kinds = {
        char_kind(ch)
        for ch in password
    }

    pool = sum(size for kind, size in used_kinds)

    return len(password) * math.log2(pool)
# ------------------------------------------------------------------------------ patterns (done)
LEET = {'4': 'a', '@': 'a', '8': 'b', '3': 'e', '6': 'g', '1': 'il', '!': 'i', '0': 'o', '$': 's', '5': 's',
        '7': 't', '+': 't', '2': 'z'}
KEY_ROWS = ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./']


def _plain_forms(piece: str) -> list[str]:
    """piece in lowercase with look-alike symbols turned back into letters ('1' can be i or l)."""
    forms = ['']
    for ch in piece.lower():
        options = LEET.get(ch, ch)
        forms = [f + o for f in forms for o in options][:16]
    return forms


def _case_variants(piece: str) -> int:
    upper = sum(ch.isupper() for ch in piece)
    if upper == 0:
        return 1
    if upper == len(piece) or (upper == 1 and piece[0].isupper()):
        return 2
    return min(2 ** upper, 1024)


def find_words(password: str, words: dict[str, int] = WORDS) -> list[Match]:
    """Common words anywhere in the password, in any case, with look-alike symbols such as @ for a."""
    found = []
    for i in range(len(password)):
        for j in range(i + 3, len(password) + 1):
            piece = password[i:j]
            for form in _plain_forms(piece):
                if form in words:
                    swapped = sum(ch.lower() not in 'abcdefghijklmnopqrstuvwxyz' for ch in piece)
                    guesses = words[form] * _case_variants(piece) * 2 ** min(swapped, 4)
                    found.append(Match(i, j, 'word', guesses, 'swapped' if swapped else ''))
                    break
    return found


def find_keyboard(password: str) -> list[Match]:
    """Four or more neighbouring keys from one row, either way: qwer, poiu, asdf, 7890."""
    found, low = [], password.lower()
    for i in range(len(low)):
        best = 0
        for row in KEY_ROWS:
            for line in (row, row[::-1]):
                j = i
                while j < len(low) and low[i:j + 1] in line:
                    j += 1
                best = max(best, j - i)
        if best >= 4:
            found.append(Match(i, i + best, 'keyboard', 100 * best))
    return found


def find_repeats(password: str) -> list[Match]:
    """One character three or more times in a row: aaa, 1111, !!!."""
    found, i = [], 0
    while i < len(password):
        j = i
        while j < len(password) and password[j] == password[i]:
            j += 1
        if j - i >= 3:
            found.append(Match(i, j, 'repeat', char_kind(password[i])[1] * (j - i)))
        i = j
    return found


def find_years(password: str) -> list[Match]:
    """Four digits that read as a year from 1900 to 2039."""
    return [Match(i, i + 4, 'year', 140) for i in range(len(password) - 3)
            if password[i:i + 4].isdigit() and 1900 <= int(password[i:i + 4]) <= 2039]


# ------------------------------------------------------------------------------ TODO 3: sequences
def find_sequences(password: str) -> list[Match]:
    """Find increasing and decreasing sequences of three or more characters."""
    found = []

    def get_kind(ch):
        if 'a' <= ch <= 'z':
            return 'lower'
        if 'A' <= ch <= 'Z':
            return 'upper'
        if '0' <= ch <= '9':
            return 'digit'
        return None

    for i in range(len(password)):
        kind = get_kind(password[i])

        if kind is None:
            continue

        for direction in (1, -1):

            # Skip if the previous character already continues this sequence.
            if i > 0:
                if get_kind(password[i - 1]) == kind:
                    if ord(password[i]) - ord(password[i - 1]) == direction:
                        continue

            j = i + 1

            while j < len(password):
                if get_kind(password[j]) != kind:
                    break

                if ord(password[j]) - ord(password[j - 1]) != direction:
                    break

                j += 1

            length = j - i

            if length >= 3:
                ch = password[i]

                if kind == 'digit':
                    starts = 4 if ch in '019' else 10
                else:
                    starts = 4 if ch.lower() in 'az' else 26

                guesses = starts * length

                if direction == -1:
                    guesses *= 2

                found.append(Match(i, j, 'sequence', guesses))

    return found


def all_matches(password: str) -> list[Match]:
    found = find_words(password) + find_keyboard(password) + find_repeats(password) + find_years(password)
    found += find_sequences(password)
    if password in BREACHED:
        found.append(Match(0, len(password), 'breached', BREACHED[password]))
    return found


# ------------------------------------------------------------------------------ TODO 4: the cheapest cover
def cheapest_cover(password: str, matches: list[Match]) -> tuple[float, list[Match]]:
    """Find the cheapest chain of patterns and brute-force characters."""
    n = len(password)

    if n == 0:
        return 0.0, []

    # Store the cheapest cost and path up to each position.
    dp = [float('inf')] * (n + 1)
    paths = [[] for _ in range(n + 1)]

    dp[0] = 0.0

    for i in range(n):
        if dp[i] == float('inf'):
            continue

        # Option 1: Guess one character using brute force.
        guesses = char_kind(password[i])[1]
        brute = Match(i, i + 1, 'brute force', guesses)

        cost = math.log2(guesses)

        if dp[i] + cost < dp[i + 1]:
            dp[i + 1] = dp[i] + cost
            paths[i + 1] = paths[i] + [brute]

        # Option 2: Use a matching pattern.
        for match in matches:
            if match.start == i and match.end <= n:
                pattern_cost = math.log2(max(match.guesses, 1))
                new_cost = dp[i] + pattern_cost

                if new_cost < dp[match.end]:
                    dp[match.end] = new_cost
                    paths[match.end] = paths[i] + [match]

    # Merge neighbouring brute-force characters.
    merged = []

    for part in paths[n]:
        if (merged and part.kind == 'brute force'
                and merged[-1].kind == 'brute force'
                and merged[-1].end == part.start):

            previous = merged[-1]

            merged[-1] = Match(
                previous.start,
                part.end,
                'brute force',
                previous.guesses * part.guesses
            )
        else:
            merged.append(part)

    return dp[n], merged


# ------------------------------------------------------------------------------ TODO 5: the strength class
def classify(bits: float, breached: bool = False) -> str:
    """Classify password strength based on entropy bits."""
    if breached:
        return 'Weak'

    for threshold, strength in CLASSES:
        if bits >= threshold:
            return strength

    return 'Weak'

# ------------------------------------------------------------------------------ TODO 6: advice
def advice(report: Report) -> list[str]:
    """Give useful password improvement advice without revealing password content."""
    suggestions = []

    if report.breached:
        suggestions.append(
            "This password appears in the breach list. Change it immediately and do not reuse it."
        )

    if report.length < POLICY['min_length']:
        missing = POLICY['min_length'] - report.length

        if missing == 1:
            suggestions.append(
               "Please add 1 character to reach the minimum length."
            )
        else:
            suggestions.append(
                f"Please add {missing} characters to reach the minimum length."
            )

    if report.strength in ('Weak', 'Moderate'):
        kinds = {part.kind for part in report.parts}

        if 'word' in kinds:
            word_parts = [
                part for part in report.parts
                if part.kind == 'word'
            ]

            if sum(part.end - part.start for part in word_parts) >= report.length / 2:
                suggestions.append(
                    "Avoid common dictionary words and predictable phrases."
                )

            if any(part.detail == 'swapped' for part in word_parts):
                suggestions.append(
                    "Avoid replacing letters with look-alike numbers or symbols."
                )

        if 'sequence' in kinds:
            suggestions.append(
                "Avoid predictable letter or number sequences."
            )

        if 'repeat' in kinds:
            suggestions.append(
                "Avoid repeating the same character several times."
            )

        if 'keyboard' in kinds:
            suggestions.append(
                "Avoid keyboard patterns and neighbouring keys."
            )

        if 'year' in kinds:
            suggestions.append(
                "Avoid predictable years and dates."
            )

    if not suggestions:
        if report.strength in ('Strong', 'Exceptional'):
            suggestions.append(
                "Good work! Your password has strong resistance to guessing."
            )
        else:
            suggestions.append(
                "Try a longer, less predictable password or passphrase."
            )

    return suggestions[:4]
# ------------------------------------------------------------------------------ putting it together (done)
def time_to_guess(bits: float, rate: float) -> str:
    """How long trying 2**bits guesses takes at rate guesses a second, in plain words."""
    seconds = 2 ** min(bits, 200) / rate
    for size, unit in [(31_557_600 * 1e6, None), (31_557_600, 'year'), (86_400, 'day'), (3_600, 'hour'),
                       (60, 'minute'), (1, 'second')]:
        if seconds >= size:
            if unit is None:
                return 'over a million years'
            count = round(seconds / size)
            return f'{count:,} {unit}{"s" if count != 1 else ""}'
    return 'instantly'


def analyse(password: str, username: str = '') -> Report:
    breached = password in BREACHED
    bits, parts = cheapest_cover(password, all_matches(password))
    naive = charset_bits(password)
    bits = min(bits, naive)
    report = Report(len(password), naive, bits, classify(bits, breached), breached,
                    check_policy(password, username), parts)
    report.advice = advice(report)
    return report
