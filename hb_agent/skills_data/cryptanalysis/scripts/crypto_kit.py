"""Standard-library helper functions for authorized cryptanalysis puzzles.

The functions return Python objects suitable for inspection from ``run_python``.
Ranking scores are heuristics for narrowing candidates, never proof of correctness.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
import string
import urllib.parse
from collections import Counter


ENGLISH_FREQ = {
    "a": 0.08167,
    "b": 0.01492,
    "c": 0.02782,
    "d": 0.04253,
    "e": 0.12702,
    "f": 0.02228,
    "g": 0.02015,
    "h": 0.06094,
    "i": 0.06966,
    "j": 0.00153,
    "k": 0.00772,
    "l": 0.04025,
    "m": 0.02406,
    "n": 0.06749,
    "o": 0.07507,
    "p": 0.01929,
    "q": 0.00095,
    "r": 0.05987,
    "s": 0.06327,
    "t": 0.09056,
    "u": 0.02758,
    "v": 0.00978,
    "w": 0.02360,
    "x": 0.00150,
    "y": 0.01974,
    "z": 0.00074,
}
COMMON_WORDS = {
    "a", "about", "after", "again", "all", "also", "an", "and", "any", "are",
    "as", "at", "be", "because", "been", "before", "but", "by", "can", "come",
    "could", "ctf", "day", "did", "do", "down", "each", "find", "first", "flag",
    "for", "from", "get", "give", "go", "good", "have", "he", "hello", "her",
    "here", "him", "his", "how", "i", "if", "in", "into", "is", "it", "its",
    "just", "key", "know", "like", "long", "look", "made", "make", "many", "may",
    "me", "more", "most", "my", "new", "no", "not", "now", "number", "of", "on",
    "one", "only", "or", "other", "our", "out", "over", "part", "password",
    "people", "quick", "said", "same", "see", "secret", "she", "so", "some",
    "than", "that", "the", "their", "them", "then", "there", "these", "they",
    "think", "this", "time", "to", "two", "up", "use", "very", "want", "was",
    "water", "way", "we", "well", "were", "what", "when", "where", "which",
    "who", "why", "will", "with", "word", "world", "would", "write", "you",
    "your",
}
MORSE = {
    "a": ".-",
    "b": "-...",
    "c": "-.-.",
    "d": "-..",
    "e": ".",
    "f": "..-.",
    "g": "--.",
    "h": "....",
    "i": "..",
    "j": ".---",
    "k": "-.-",
    "l": ".-..",
    "m": "--",
    "n": "-.",
    "o": "---",
    "p": ".--.",
    "q": "--.-",
    "r": ".-.",
    "s": "...",
    "t": "-",
    "u": "..-",
    "v": "...-",
    "w": ".--",
    "x": "-..-",
    "y": "-.--",
    "z": "--..",
    "0": "-----",
    "1": ".----",
    "2": "..---",
    "3": "...--",
    "4": "....-",
    "5": ".....",
    "6": "-....",
    "7": "--...",
    "8": "---..",
    "9": "----.",
    ".": ".-.-.-",
    ",": "--..--",
    "?": "..--..",
    "/": "-..-.",
}
MORSE_INV = {code: char for char, code in MORSE.items()}


def _as_bytes(value: bytes | bytearray | str, name: str = "data") -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        try:
            return value.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"{name} 含非 latin-1 字符；密码字节请用 bytes.fromhex / base64 解码后传入"
            ) from exc
    raise TypeError(f"{name} 必须是 bytes、bytearray 或 latin-1 字符串")


def _text_from_bytes(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if all(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in data):
            text = data.decode("latin-1")
        else:
            return None
    if not text:
        return None
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    if printable / len(text) < 0.85:
        return None
    return text


def score_text(text: str) -> float:
    """Heuristic text-likeness score; useful only for ranking candidates."""
    if not isinstance(text, str):
        raise TypeError("text 必须是字符串")
    value = text.strip()
    if not value:
        return -1e9
    _ = len(value)
    printable = sum(1 for char in value if char.isprintable() or char in "\r\n\t")
    ratio = printable / len(value)
    lowered = value.lower()
    letters = [char for char in lowered if char in ENGLISH_FREQ]
    letter_ratio = len(letters) / len(value)
    score = 2.0 * ratio - 20.0 * (1.0 - ratio)
    score += 12.0 * letter_ratio
    log_likelihood = 0.0
    for char in lowered:
        if char in ENGLISH_FREQ:
            log_likelihood += math.log(ENGLISH_FREQ[char])
        elif char == " ":
            log_likelihood += math.log(0.17)
        elif char.isdigit():
            log_likelihood += math.log(0.008)
        elif "\u4e00" <= char <= "\u9fff":
            log_likelihood += math.log(0.02)
        else:
            log_likelihood += math.log(0.003)
    score += 10.0 * (log_likelihood / len(value) + 3.0)
    spaces = value.count(" ")
    score += 4.0 * (spaces / len(value))
    cjk = sum(1 for char in value if "\u4e00" <= char <= "\u9fff")
    score += 12.0 * (cjk / len(value))
    punctuation = sum(
        1
        for char in value
        if not char.isalnum() and not char.isspace()
    )
    score -= 3.0 * (punctuation / len(value))
    tokens = re.findall(r"[a-z]+", lowered)
    common = sum(1 for token in tokens if token in COMMON_WORDS)
    score += min(common, 12) * 1.5
    return round(score, 4)


def frequency(text: str) -> list[dict[str, object]]:
    """ASCII-letter frequencies, sorted by descending count."""
    counts = Counter(char for char in text.lower() if char in ENGLISH_FREQ)
    total = sum(counts.values())
    return [
        {
            "char": char,
            "count": count,
            "ratio": round(count / total, 6) if total else 0.0,
        }
        for char, count in sorted(
            counts.items(), key=lambda item: (-item[1], item[0])
        )
    ]


def index_of_coincidence(text: str) -> float:
    """Index of coincidence over ASCII letters only."""
    letters = [char.lower() for char in text if char.lower() in ENGLISH_FREQ]
    length = len(letters)
    if length < 2:
        return 0.0
    counts = Counter(letters)
    return round(
        sum(count * (count - 1) for count in counts.values())
        / (length * (length - 1)),
        6,
    )


def rot(text: str, shift: int) -> str:
    result: list[str] = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)


def caesar_bruteforce(text: str, top: int = 10) -> list[dict[str, object]]:
    candidates = [
        {"shift": shift, "score": score_text(rot(text, shift)), "text": rot(text, shift)}
        for shift in range(26)
    ]
    candidates.sort(key=lambda item: (-float(item["score"]), int(item["shift"])))
    return candidates[: max(1, min(top, 26))]


def atbash(text: str) -> str:
    result: list[str] = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr(25 - (ord(char) - base) + base))
        else:
            result.append(char)
    return "".join(result)


def vigenere(text: str, key: str, decode: bool = True) -> str:
    key_letters = [char.lower() for char in key if char.isalpha() and char.isascii()]
    if not key_letters:
        raise ValueError("key 至少需要一个 ASCII 字母")
    shifts = [ord(char) - ord("a") for char in key_letters]
    result: list[str] = []
    position = 0
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            delta = shifts[position % len(shifts)]
            if decode:
                delta = -delta
            result.append(chr((ord(char) - base + delta) % 26 + base))
            position += 1
        else:
            result.append(char)
    return "".join(result)


def _vigenere_break_score(text: str) -> float:
    return score_text(text)


def vigenere_break(
    text: str,
    max_key_length: int = 20,
    top: int = 5,
) -> list[dict[str, object]]:
    letters = [char.lower() for char in text if char.lower() in ENGLISH_FREQ]
    if len(letters) < 4:
        return []
    limit = max(1, min(max_key_length, max(1, len(letters) // 2)))
    candidates: list[dict[str, object]] = []
    for length in range(1, limit + 1):
        columns = ["".join(letters[index::length]) for index in range(length)]
        key_chars: list[str] = []
        for column in columns:
            best_shift = 0
            best_score = -1e18
            for shift in range(26):
                candidate = rot(column, -shift)
                value = _vigenere_break_score(candidate)
                if value > best_score:
                    best_score = value
                    best_shift = shift
            key_chars.append(chr(ord("a") + best_shift))
        key = "".join(key_chars)
        plaintext = vigenere(text, key, decode=True)
        candidates.append(
            {
                "key": key,
                "key_length": length,
                "score": score_text(plaintext),
                "text": plaintext,
            }
        )
    candidates.sort(key=lambda item: (-float(item["score"]), int(item["key_length"])))
    return candidates[: max(1, min(top, limit))]


def rail_fence_encode(text: str, rails: int) -> str:
    if rails < 2:
        raise ValueError("rails 必须 >= 2")
    rows: list[list[str]] = [[] for _ in range(rails)]
    rail = 0
    direction = 1
    for char in text:
        rows[rail].append(char)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    return "".join("".join(row) for row in rows)


def rail_fence_decode(text: str, rails: int) -> str:
    if rails < 2:
        raise ValueError("rails 必须 >= 2")
    pattern: list[int] = []
    rail = 0
    direction = 1
    for _ in text:
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    counts = Counter(pattern)
    chunks: list[list[str]] = []
    position = 0
    for index in range(rails):
        size = counts.get(index, 0)
        chunks.append(list(text[position : position + size]))
        position += size
    indices = [0] * rails
    result: list[str] = []
    for index in pattern:
        result.append(chunks[index][indices[index]])
        indices[index] += 1
    return "".join(result)


def morse_encode(plain: str) -> str:
    words: list[str] = []
    for word in plain.lower().split():
        codes: list[str] = []
        for char in word:
            if char not in MORSE:
                raise ValueError(f"Morse 不支持字符: {char!r}")
            codes.append(MORSE[char])
        words.append(" ".join(codes))
    return " / ".join(words)


def morse_decode(code: str) -> str:
    words: list[str] = []
    for word in re.split(r"\s*/\s*", code.strip().replace("|", "/")):
        tokens = word.split()
        chars: list[str] = []
        for token in tokens:
            if token not in MORSE_INV:
                raise ValueError(f"未知 Morse 码: {token}")
            chars.append(MORSE_INV[token])
        words.append("".join(chars))
    return " ".join(words)


def _best_column_key(column: bytes) -> int:
    best_key = 0
    best_score = -1e18
    for key in range(256):
        text = _text_from_bytes(bytes(byte ^ key for byte in column))
        if text is None:
            continue
        value = score_text(text)
        if value > best_score:
            best_score = value
            best_key = key
    return best_key


def _repeating_xor_text(raw: bytes, key: bytes) -> str | None:
    plain = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(raw))
    return _text_from_bytes(plain)


def _refine_repeating_key(
    raw: bytes,
    key: bytes,
    passes: int = 2,
    sample_limit: int = 1200,
) -> bytes:
    """Coordinate ascent on the key using the whole-sample text score."""
    sample = raw[:sample_limit]
    refined = bytearray(key)
    best_text = _repeating_xor_text(sample, bytes(refined))
    best_score = score_text(best_text) if best_text is not None else -1e18
    for _ in range(passes):
        changed = False
        for position in range(len(refined)):
            original = refined[position]
            best_byte = original
            for candidate in range(256):
                if candidate == original:
                    continue
                refined[position] = candidate
                text = _repeating_xor_text(sample, bytes(refined))
                if text is None:
                    continue
                value = score_text(text)
                if value > best_score:
                    best_score = value
                    best_byte = candidate
            refined[position] = best_byte
            if best_byte != original:
                changed = True
        if not changed:
            break
    return bytes(refined)


def xor_bytes(data: bytes | bytearray | str, key: bytes | bytearray | str) -> bytes:
    left = _as_bytes(data, "data")
    right = _as_bytes(key, "key")
    if not right:
        raise ValueError("key 不能为空")
    return bytes(byte ^ right[index % len(right)] for index, byte in enumerate(left))


def xor_single_byte(
    data: bytes | bytearray | str,
    top: int = 5,
) -> list[dict[str, object]]:
    raw = _as_bytes(data)
    candidates: list[dict[str, object]] = []
    for key in range(256):
        text = _text_from_bytes(bytes(byte ^ key for byte in raw))
        if text is None:
            continue
        candidates.append(
            {
                "key": key,
                "key_hex": f"{key:02x}",
                "key_char": chr(key) if 32 <= key <= 126 else ".",
                "score": score_text(text),
                "text": text,
            }
        )
    candidates.sort(key=lambda item: (-float(item["score"]), int(item["key"])))
    return candidates[: max(1, top)]


def repeating_key_xor(
    data: bytes | bytearray | str,
    max_key_length: int = 40,
    top: int = 5,
) -> list[dict[str, object]]:
    raw = _as_bytes(data)
    if not raw:
        return []
    limit = max(1, min(max_key_length, max(1, len(raw) // 2)))
    initial: list[tuple[float, int, bytes]] = []
    for length in range(1, limit + 1):
        columns = [raw[index::length] for index in range(length)]
        key = bytes(_best_column_key(column) for column in columns)
        text = _repeating_xor_text(raw, key)
        if text is None:
            continue
        initial.append((score_text(text), length, key))
    initial.sort(key=lambda item: (-item[0], item[1]))

    candidates: list[dict[str, object]] = []
    seen_keys: set[bytes] = set()
    for _, length, key in initial[:8]:
        key = _refine_repeating_key(raw, key)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        plain = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(raw))
        text = _text_from_bytes(plain)
        if text is None:
            continue
        try:
            key_text = key.decode("utf-8")
        except UnicodeDecodeError:
            key_text = key.decode("latin-1")
        candidates.append(
            {
                "key": key_text,
                "key_hex": key.hex(),
                "key_length": length,
                "score": score_text(text),
                "text": text,
            }
        )
    candidates.sort(
        key=lambda item: (-float(item["score"]), int(item["key_length"]))
    )
    return candidates[: max(1, top)]


def decode_candidates(text: str, top: int = 24) -> list[dict[str, object]]:
    """Try common encodings once; returns decodable text candidates only."""
    value = text.strip()
    compact = "".join(value.split())
    candidates: list[dict[str, object]] = []
    seen: set[str] = {value}

    def add(label: str, output: bytes | str) -> None:
        if isinstance(output, bytes):
            decoded = _text_from_bytes(output)
            if decoded is None:
                return
        else:
            decoded = output
        if not decoded or decoded in seen:
            return
        seen.add(decoded)
        candidates.append(
            {
                "encoding": label,
                "score": score_text(decoded),
                "text": decoded,
            }
        )

    if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0:
        try:
            add("hex", bytes.fromhex(compact))
        except ValueError:
            pass
    if compact and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        padded = compact + "=" * (-len(compact) % 4)
        for label, decoder in (
            ("base64", base64.b64decode),
            ("base64url", base64.urlsafe_b64decode),
        ):
            try:
                add(label, decoder(padded))
            except (binascii.Error, ValueError):
                pass
        try:
            padded32 = compact.upper() + "=" * (-len(compact) % 8)
            add("base32", base64.b32decode(padded32))
        except (binascii.Error, ValueError):
            pass
        try:
            add("base85", base64.b85decode(compact.encode("ascii")))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            pass
    if "%" in value and re.search(r"%[0-9A-Fa-f]{2}", value):
        add("url", urllib.parse.unquote(value))
    candidates.sort(key=lambda item: -float(item["score"]))
    return candidates[: max(1, top)]


def identify_hash(value: str) -> list[str]:
    """Return candidate hash families by length/prefix (not a cracker)."""
    text = value.strip()
    found: list[str] = []
    if text.startswith("$2a$") or text.startswith("$2b$") or text.startswith("$2y$"):
        found.append("bcrypt")
    if text.startswith("$6$"):
        found.append("sha512-crypt")
    if text.startswith("$5$"):
        found.append("sha256-crypt")
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        if len(text) == 32:
            found.extend(["md5", "md4", "ntlm"])
        elif len(text) == 40:
            found.append("sha1")
        elif len(text) == 56:
            found.append("sha224")
        elif len(text) == 64:
            found.extend(["sha256", "sha3-256"])
        elif len(text) == 96:
            found.append("sha384")
        elif len(text) == 128:
            found.extend(["sha512", "sha3-512"])
    return found


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_r, old_s, old_t


def modinv(value: int, modulus: int) -> int:
    if modulus <= 0:
        raise ValueError("modulus 必须为正整数")
    try:
        return pow(value % modulus, -1, modulus)
    except ValueError as exc:
        raise ValueError("该值在给定模数下没有乘法逆元") from exc


def is_probable_prime(value: int) -> bool:
    if value < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small_primes:
        if value == prime:
            return True
        if value % prime == 0:
            return False
    d = value - 1
    shifts = 0
    while d % 2 == 0:
        d //= 2
        shifts += 1
    if value < 2**64:
        bases = (2, 325, 9375, 28178, 450775, 9780504, 1795265022)
    else:
        bases = small_primes
    for base in bases:
        base %= value
        if base == 0:
            continue
        x = pow(base, d, value)
        if x in (1, value - 1):
            continue
        for _ in range(shifts - 1):
            x = x * x % value
            if x == value - 1:
                break
        else:
            return False
    return True


def integer_nth_root(value: int, degree: int) -> int:
    if value < 0 or degree <= 0:
        raise ValueError("value 必须 >= 0 且 degree > 0")
    if degree == 1 or value in (0, 1):
        return value
    low = 1
    high = 1 << ((value.bit_length() + degree - 1) // degree)
    while low < high:
        middle = (low + high + 1) // 2
        if pow(middle, degree) <= value:
            low = middle
        else:
            high = middle - 1
    return low


def factor_trial(n: int, limit: int = 200000) -> tuple[list[int], int]:
    if n < 0:
        raise ValueError("n 必须 >= 0")
    if n < 2:
        return [], n
    factors: list[int] = []
    divisor = 2
    while divisor <= limit and divisor * divisor <= n:
        while n % divisor == 0:
            factors.append(divisor)
            n //= divisor
        divisor = 3 if divisor == 2 else divisor + 2
    return factors, n


def fermat_factor(n: int, iterations: int = 100000) -> tuple[int, int] | None:
    if n % 2 == 0:
        return (2, n // 2) if n > 2 else None
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max(0, iterations)):
        difference = a * a - n
        b = math.isqrt(difference)
        if b * b == difference:
            left, right = a - b, a + b
            if left > 1 and left * right == n:
                return left, right
        a += 1
    return None


def long_to_bytes(value: int, length: int | None = None) -> bytes:
    if value < 0:
        raise ValueError("value 必须 >= 0")
    if length is None:
        length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def bytes_to_long(data: bytes | bytearray | str) -> int:
    return int.from_bytes(_as_bytes(data), "big")


def rsa_small_e(
    c: int,
    e: int,
    n: int,
    max_k: int = 0,
) -> int | None:
    if e <= 1 or n <= 0:
        raise ValueError("e 必须 > 1 且 n 必须 > 0")
    for k in range(max(0, max_k) + 1):
        candidate = c + k * n
        if candidate < 0:
            continue
        root = integer_nth_root(candidate, e)
        if pow(root, e) == candidate:
            return root
    return None


def rsa_common_modulus(
    c1: int,
    e1: int,
    c2: int,
    e2: int,
    n: int,
) -> int:
    gcd_value, coefficient1, coefficient2 = extended_gcd(e1, e2)
    if gcd_value != 1:
        raise ValueError("e1 与 e2 必须互素才能使用公共模数攻击")

    def signed_power(base: int, exponent: int) -> int:
        if exponent < 0:
            base = modinv(base, n)
            exponent = -exponent
        return pow(base, exponent, n)

    return (
        signed_power(c1, coefficient1)
        * signed_power(c2, coefficient2)
    ) % n


def rsa_wiener(e: int, n: int) -> tuple[int, int] | None:
    if n <= 1 or e <= 1:
        return None
    numerator, denominator = e, n
    p_prev2, p_prev1 = 0, 1
    q_prev2, q_prev1 = 1, 0
    while denominator:
        quotient = numerator // denominator
        numerator, denominator = denominator, numerator - quotient * denominator
        numerator_p = quotient * p_prev1 + p_prev2
        numerator_q = quotient * q_prev1 + q_prev2
        p_prev2, p_prev1 = p_prev1, numerator_p
        q_prev2, q_prev1 = q_prev1, numerator_q
        k_value, d_value = numerator_p, numerator_q
        if k_value == 0 or (e * d_value - 1) % k_value:
            continue
        phi = (e * d_value - 1) // k_value
        sum_value = n - phi + 1
        discriminant = sum_value * sum_value - 4 * n
        if discriminant < 0:
            continue
        root = math.isqrt(discriminant)
        if root * root != discriminant:
            continue
        p = (sum_value + root) // 2
        q = (sum_value - root) // 2
        if p * q == n and p > 1 and q > 1:
            return (p, q) if p <= q else (q, p)
    return None


def rsa_from_factors(c: int, e: int, p: int, q: int) -> dict[str, object]:
    if p == q or not is_probable_prime(p) or not is_probable_prime(q):
        raise ValueError("p 和 q 必须是不同的素数（probable prime）")
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    message = pow(c, d, n)
    if pow(message, e, n) != c % n:
        raise ValueError("RSA 解密结果未通过重新加密校验")
    raw = long_to_bytes(message)
    return {
        "n": n,
        "phi": phi,
        "d": d,
        "m": message,
        "m_hex": raw.hex(),
        "text": _text_from_bytes(raw),
    }


__all__ = [
    "atbash",
    "bytes_to_long",
    "caesar_bruteforce",
    "decode_candidates",
    "extended_gcd",
    "factor_trial",
    "fermat_factor",
    "frequency",
    "identify_hash",
    "index_of_coincidence",
    "integer_nth_root",
    "is_probable_prime",
    "long_to_bytes",
    "modinv",
    "morse_decode",
    "morse_encode",
    "rail_fence_decode",
    "rail_fence_encode",
    "repeating_key_xor",
    "rot",
    "rsa_common_modulus",
    "rsa_from_factors",
    "rsa_small_e",
    "rsa_wiener",
    "score_text",
    "vigenere",
    "vigenere_break",
    "xor_bytes",
    "xor_single_byte",
]
