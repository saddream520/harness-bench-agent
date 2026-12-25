"""Standard-library helper functions for authorized cryptanalysis puzzles.

The functions return Python objects suitable for inspection from ``run_python``.
Ranking scores are heuristics for narrowing candidates, never proof of correctness.
"""
from __future__ import annotations

import base64
import binascii
import math
import random
import re
import string
import urllib.parse
from array import array
from collections import Counter, deque
from itertools import combinations, islice, product
from pathlib import Path


CRYPTO_PROOF_SCHEMA_VERSION = 3
MECHANICAL_ENCODING_LAYERS = frozenset(
    {"hex", "base64", "base64url", "base32", "base85", "url", "morse"}
)
RUNTIME_PROOF_KINDS = (
    "encoding_chain",
    "substitution",
    "caesar",
    "atbash",
    "vigenere",
    "rail_fence",
    "xor",
    "rsa",
    "hill",
)
ANALYSIS_ONLY_METHODS: dict[str, str] = {}
CRIB_SOURCES = ("prompt", "guess", "none")


def _mechanical_encoding_chain(layers: object) -> bool:
    """Return whether every layer is a deterministic, low-ambiguity encoding."""
    if not isinstance(layers, (list, tuple)) or not layers:
        return False
    return all(
        isinstance(layer, str)
        and layer.strip().lower() in MECHANICAL_ENCODING_LAYERS
        for layer in layers
    )


def runtime_proof_schema() -> dict[str, object]:
    """Describe the proof contract shared by helpers and the runtime verifier."""
    return {
        "schema_version": CRYPTO_PROOF_SCHEMA_VERSION,
        "supported_proof_kinds": list(RUNTIME_PROOF_KINDS),
        "mechanical_encoding_layers": sorted(MECHANICAL_ENCODING_LAYERS),
        "analysis_only": dict(ANALYSIS_ONLY_METHODS),
        "crib_sources": list(CRIB_SOURCES),
        "rules": {
            "mechanical_replay": (
                "A pure deterministic encoding chain may be accepted from replay alone."
            ),
            "semantic_constraints": (
                "Reverse, rotation, substitution, Caesar, Vigenere, rail fence and "
                "statistical solving require explicit prompt constraints or the "
                "runtime's independent strong-verification check; self-reported "
                "heuristic flags do not weaken an already hard-verifiable proof."
            ),
            "hill": (
                "Hill puzzles need a non-identity invertible mod-256 matrix and an "
                "independently replayed block ciphertext/plaintext pair. `candidate` "
                "is the clean UTF-8 text; PKCS#7 or NUL tail padding is replayed via "
                "`padding_hex` so exact byte-level encryption/decryption still holds. "
                "The runtime also checks strict UTF-8 and Chinese/English quality."
            ),
            "prompt_crib": (
                "Only a crib that appears in the prompt may be labelled "
                "crib_source=prompt and counted as hard semantic evidence."
            ),
            "flag_shape": "A flag-like shape never certifies correctness by itself.",
        },
    }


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


_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{0,31})"
    r"\{[^{}\r\n]{1,200}\}(?![A-Za-z0-9_])"
)
_PREFIX_HINT_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{0,31})\{")
_MORSE_ELIGIBLE_RE = re.compile(r"[.\-/| \t\r\n{}_]+")
_ENCODING_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "base64url",
        re.compile(
            r"(?<![A-Za-z0-9_])base\s*64[-_ ]?url(?:safe)?(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        "base64",
        re.compile(
            r"(?<![A-Za-z0-9_])base\s*64(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        "base32",
        re.compile(
            r"(?<![A-Za-z0-9_])base\s*32(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        "base85",
        re.compile(
            r"(?<![A-Za-z0-9_])base\s*85(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        "hex",
        re.compile(r"(?<![A-Za-z0-9_])hex(?![A-Za-z0-9_])|十六进制", re.IGNORECASE),
    ),
    (
        "url",
        re.compile(
            r"(?<![A-Za-z0-9_])url(?:\s*(?:编码|encode(?:d|ing)?))?(?![A-Za-z0-9_])"
            r"|百分号编码",
            re.IGNORECASE,
        ),
    ),
    (
        "morse",
        re.compile(
            r"(?<![A-Za-z0-9_])morse(?![A-Za-z0-9_])|摩斯(?:电码)?|摩尔斯",
            re.IGNORECASE,
        ),
    ),
    (
        "reverse",
        re.compile(
            r"(?<![A-Za-z0-9_])reverse[d]?(?![A-Za-z0-9_])|反转|倒序|镜像",
            re.IGNORECASE,
        ),
    ),
    (
        "caesar",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:caesar|rot(?:\s*-?\d+)?)(?![A-Za-z0-9_])|凯撒",
            re.IGNORECASE,
        ),
    ),
    (
        "vigenere",
        re.compile(
            r"(?<![A-Za-z0-9_])vigen[eè]re(?![A-Za-z0-9_])|维吉尼亚|维尼吉亚",
            re.IGNORECASE,
        ),
    ),
    (
        "xor",
        re.compile(
            r"(?<![A-Za-z0-9_])xor(?![A-Za-z0-9_])|异或",
            re.IGNORECASE,
        ),
    ),
    (
        "atbash",
        re.compile(
            r"(?<![A-Za-z0-9_])atbash(?![A-Za-z0-9_])|埃特巴什",
            re.IGNORECASE,
        ),
    ),
    (
        "rail_fence",
        re.compile(
            r"(?<![A-Za-z0-9_])rail\s*fence(?![A-Za-z0-9_])|栅栏",
            re.IGNORECASE,
        ),
    ),
)
_LAYER_HINT_RE = re.compile(
    r"(?:一共|总共|共|经过|嵌套|套了|用了|使用了|编码了|编码)?\s*"
    r"([1-9]|[12]\d|[一二两三四五六七八九十])\s*(?:层|轮)(?:编码)?",
    re.IGNORECASE,
)
_LAYER_HINT_EN_RE = re.compile(
    r"(?<!\d)([1-9]\d?)\s+(?:layers?|rounds?)(?:\s+of)?(?:\s+encoding)?",
    re.IGNORECASE,
)
_KNOWN_PLAINTEXT_RE = re.compile(
    r"(?:已知明文(?:前缀)?|known\s+plaintext(?:\s+prefix)?)\s*"
    r"(?:是|为|[:：=]|is)?\s*[`\"'“”]?([A-Za-z0-9_{}\-]{2,64})",
    re.IGNORECASE,
)
_KEY_HINT_PATTERNS = (
    re.compile(
        r"(?:key|keyword|密钥|秘钥)\s*(?:is|为|是|[:：=])\s*"
        r"[`\"'“”]?([A-Za-z0-9_{}\-]{1,64})",
        re.IGNORECASE,
    ),
)
_SHIFT_HINT_PATTERNS = (
    re.compile(
        r"(?<![A-Za-z0-9_])(?:rot|caesar)\s*[-=:]?\s*(\d{1,2})(?![A-Za-z0-9_])",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:凯撒|位移|偏移|shift)\s*(?:为|是|[:：=])?\s*(\d{1,2})",
        re.IGNORECASE,
    ),
)
_CHINESE_NUMERALS = {
    "一": 1,
    "二": 2,
    "两": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
    "十": 10,
}
_RECURSIVE_OPS = ("hex", "base64", "base64url", "base32", "url", "morse")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    return printable / len(text)


def _compact_text(text: str) -> str:
    return "".join(text.split())


def _hex_eligible(text: str) -> bool:
    compact = _compact_text(text)
    return (
        bool(compact)
        and len(compact) % 2 == 0
        and re.fullmatch(r"[0-9a-fA-F]+", compact) is not None
    )


def _base64_eligible(text: str, *, urlsafe: bool = False) -> bool:
    compact = _compact_text(text)
    if len(compact) < 4 or len(compact) % 4 == 1:
        return False
    core = compact.rstrip("=")
    if not core or len(compact) - len(core) > 2 or "=" in core:
        return False
    alphabet = "A-Za-z0-9_-" if urlsafe else "A-Za-z0-9+/"
    return re.fullmatch(f"[{alphabet}]+", core) is not None


def _base32_eligible(text: str) -> bool:
    compact = _compact_text(text).upper()
    core = compact.rstrip("=")
    if not core or "=" in core or len(compact) - len(core) > 6:
        return False
    return re.fullmatch(r"[A-Z2-7]+", core) is not None


def _url_eligible(text: str) -> bool:
    return re.search(r"%[0-9A-Fa-f]{2}", text) is not None


def _morse_eligible(text: str) -> bool:
    value = text.strip()
    if not value or "." not in value and "-" not in value:
        return False
    if _MORSE_ELIGIBLE_RE.fullmatch(value) is None:
        return False
    tokens = [token for token in re.split(r"[/|\s]+", value) if token]
    return len(tokens) >= 2


def morse_decode_tolerant(code: str) -> str | None:
    """Decode Morse while preserving literal ``{`` / ``}`` / ``_`` tokens."""
    value = code.strip()
    if not _morse_eligible(value):
        return None
    output: list[str] = []
    for part_index, part in enumerate(value.replace("|", "/").split("/")):
        if part_index:
            output.append(" ")
        for token in part.split():
            if token in MORSE_INV:
                output.append(MORSE_INV[token])
            elif token in "{}_":
                output.append(token)
            else:
                return None
    decoded = "".join(output)
    return decoded if any(char.isalnum() for char in decoded) else None


def _decode_operation(text: str, operation: str) -> str | None:
    value = text.strip()
    if not value:
        return None
    if operation == "atbash":
        return atbash(value)
    if operation in {"rot13", "rot-13"}:
        return rot(value, 13)
    if operation == "reverse":
        return value[::-1] if len(value) > 1 else None
    if operation == "hex":
        if not _hex_eligible(value):
            return None
        try:
            return _text_from_bytes(bytes.fromhex(_compact_text(value)))
        except ValueError:
            return None
    if operation in {"base64", "base64url"}:
        if not _base64_eligible(value, urlsafe=operation == "base64url"):
            return None
        compact = _compact_text(value)
        padded = compact + "=" * (-len(compact) % 4)
        try:
            if operation == "base64":
                raw = base64.b64decode(padded, validate=True)
            else:
                raw = base64.b64decode(padded, altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            return None
        return _text_from_bytes(raw)
    if operation == "base32":
        if not _base32_eligible(value):
            return None
        core = _compact_text(value).upper().rstrip("=")
        try:
            raw = base64.b32decode(core + "=" * (-len(core) % 8))
        except (binascii.Error, ValueError):
            return None
        return _text_from_bytes(raw)
    if operation == "base85":
        try:
            raw = base64.b85decode(_compact_text(value).encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return None
        return _text_from_bytes(raw)
    if operation == "url":
        if not _url_eligible(value):
            return None
        decoded = urllib.parse.unquote(value)
        return decoded if decoded and decoded != value else None
    if operation == "morse":
        return morse_decode_tolerant(value)
    return None


def _decode_once(text: str) -> list[tuple[str, str]]:
    decoded: list[tuple[str, str]] = []
    seen = {text}
    for operation in (*_RECURSIVE_OPS, "reverse"):
        value = _decode_operation(text, operation)
        if value is None or value in seen:
            continue
        seen.add(value)
        decoded.append((operation, value))
    return decoded


def _unique_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            output.append(value)
    return output


def _normalise_prefixes(value: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    return [str(item) for item in value if str(item)]


def flag_prefix(text: str) -> str | None:
    """Return a flag-like prefix such as ``FLAG{`` if present."""
    match = _FLAG_RE.search(text)
    return match.group(1) + "{" if match else None


def is_flag_like(text: str) -> bool:
    return _FLAG_RE.search(text) is not None


def _decode_probe(text: str, operation: str) -> dict[str, object]:
    eligible = {
        "hex": _hex_eligible(text),
        "base64": _base64_eligible(text),
        "base64url": _base64_eligible(text, urlsafe=True),
        "base32": _base32_eligible(text),
        "url": _url_eligible(text),
        "morse": _morse_eligible(text),
    }[operation]
    decoded = _decode_operation(text, operation) if eligible else None
    return {
        "eligible": bool(eligible),
        "decodes": decoded is not None,
        "preview": (decoded or "")[:120],
    }


def fingerprint_text(text: str) -> dict[str, object]:
    """Report cheap encoding fingerprints; never treat a score as proof."""
    if not isinstance(text, str):
        raise TypeError("text 必须是字符串")
    value = text.strip()
    base64_probe = _decode_probe(value, "base64")
    base64url_probe = _decode_probe(value, "base64url")
    probes: dict[str, object] = {
        "hex": _decode_probe(value, "hex"),
        "base64": base64_probe,
        "base64url": base64url_probe,
        "base32": _decode_probe(value, "base32"),
        "url": _decode_probe(value, "url"),
        "morse": _decode_probe(value, "morse"),
    }
    forward_score = score_text(value) if value else 0.0
    reversed_value = value[::-1]
    reverse_score = score_text(reversed_value) if reversed_value else 0.0
    reverse_flag = is_flag_like(reversed_value)
    reverse = {
        "preview": reversed_value[:120],
        "score": reverse_score,
        "gain": round(reverse_score - forward_score, 4),
        "flag_like": reverse_flag,
    }
    likely = [
        operation
        for operation in ("hex", "base64", "base64url", "base32", "url", "morse")
        if bool(probes[operation]["decodes"])  # type: ignore[index]
    ]
    if reversed_value and (reverse_flag or reverse_score > forward_score + 0.5):
        likely.append("reverse")
    return {
        "length": len(value),
        "printable_ratio": round(_printable_ratio(value), 4),
        "charset": {
            "ascii_only": value.isascii(),
            "has_letters": any(char.isalpha() for char in value),
            "has_digits": any(char.isdigit() for char in value),
            "has_symbols": any(
                not char.isalnum() and not char.isspace() for char in value
            ),
            "whitespace_count": sum(char.isspace() for char in value),
        },
        "flag_like": is_flag_like(value),
        "flag_prefix": flag_prefix(value),
        "hex": probes["hex"],
        "base64": base64_probe,
        "base64url": base64url_probe,
        "base32": probes["base32"],
        "url": probes["url"],
        "morse": probes["morse"],
        "reverse": reverse,
        "likely_encodings": likely,
    }


def _extract_known_prefixes(prompt: str) -> list[str]:
    return _unique_strings(
        [match.group(1) + "{" for match in _PREFIX_HINT_RE.finditer(prompt)]
    )


def _extract_known_plaintexts(prompt: str) -> list[str]:
    found = [match.group(1) for match in _KNOWN_PLAINTEXT_RE.finditer(prompt)]
    return _unique_strings(found)


def _extract_key_clues(prompt: str) -> list[str]:
    found: list[str] = []
    for pattern in _KEY_HINT_PATTERNS:
        found.extend(match.group(1) for match in pattern.finditer(prompt))
    return _unique_strings(found)


def _extract_shift_clues(prompt: str) -> list[int]:
    found: list[int] = []
    for pattern in _SHIFT_HINT_PATTERNS:
        for match in pattern.finditer(prompt):
            value = int(match.group(1))
            if value not in found:
                found.append(value)
    return found


def _extract_layer_count(prompt: str) -> int | None:
    for match in _LAYER_HINT_RE.finditer(prompt):
        if prompt[: match.start()].rstrip().endswith("第"):
            continue
        token = match.group(1)
        return _CHINESE_NUMERALS.get(token, int(token) if token.isdigit() else None)
    for match in _LAYER_HINT_EN_RE.finditer(prompt):
        return int(match.group(1))
    return None


def extract_clues(prompt: str = "", ciphertext: str = "") -> dict[str, object]:
    """Build a structured clue record to print before attempting a solve."""
    source = prompt or ""
    encoded = ciphertext or ""
    fingerprints = fingerprint_text(encoded)
    explicit = [
        name
        for name, pattern in _ENCODING_HINT_PATTERNS
        if pattern.search(source)
    ]
    return {
        "explicit_encodings": explicit,
        "layer_count_hint": _extract_layer_count(source),
        "known_prefixes": _extract_known_prefixes(source),
        "known_plaintexts": _extract_known_plaintexts(source),
        "key_clues": _extract_key_clues(source),
        "shift_clues": _extract_shift_clues(source),
        "fingerprints": fingerprints,
        "likely_encodings": fingerprints["likely_encodings"],
    }


def recursive_decode(
    text: str,
    *,
    max_depth: int = 6,
    top: int = 20,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    max_states: int = 256,
) -> list[dict[str, object]]:
    """Bounded recursive decoding over evidenced encoding shapes.

    It explores only shape-eligible layers (hex, base64/base64url, base32,
    url, tolerant Morse, reverse), deduplicates decoded states, and ranks by
    known-prefix/flag hits and a text-likeness heuristic. It never proves a
    plaintext; pass the useful candidate and chain to ``verify_candidate``.
    """
    if not isinstance(text, str):
        raise TypeError("text 必须是字符串")
    initial = text.strip()
    if not initial:
        return []
    depth_limit = max(0, min(int(max_depth), 12))
    state_limit = max(1, min(int(max_states), 2000))
    top_limit = max(1, min(int(top), 100))
    prefixes = _normalise_prefixes(known_prefixes)
    seen = {initial}
    queue: deque[tuple[str, list[str]]] = deque([(initial, [])])
    states: list[tuple[str, list[str]]] = [(initial, [])]
    while queue and len(states) < state_limit:
        current, chain = queue.popleft()
        if len(chain) >= depth_limit:
            continue
        for operation, decoded in _decode_once(current):
            if decoded in seen:
                continue
            seen.add(decoded)
            next_chain = chain + [operation]
            states.append((decoded, next_chain))
            queue.append((decoded, next_chain))
            if len(states) >= state_limit:
                break
    candidates: list[dict[str, object]] = []
    for value, chain in states:
        prefix_match = (
            any(value.startswith(prefix) for prefix in prefixes)
            if prefixes
            else None
        )
        candidates.append(
            {
                "text": value,
                "score": score_text(value),
                "chain": chain,
                "depth": len(chain),
                "flag_like": is_flag_like(value),
                "known_prefix_match": prefix_match,
            }
        )
    candidates.sort(
        key=lambda item: (
            -int(item["known_prefix_match"] is True),
            -int(bool(item["flag_like"])),
            -float(item["score"]),
            int(item["depth"]),
            str(item["text"]),
        )
    )
    return candidates[:top_limit]


def verify_candidate(
    original: str,
    candidate: str,
    chain: list[str] | None = None,
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    prompt: str | None = None,
) -> dict[str, object]:
    """Replay a decode chain and record mechanical/semantic/strong proof data.

    ``chain_matches`` is mechanical proof that the chain transforms the input
    into the candidate. ``verified`` additionally requires a constraint that
    actually appears in ``prompt``. The runtime may still accept a non-flag
    blind solution through its independent bidirectional replay and English
    quality check; callers must not set constraints that are merely guessed.
    """
    current: str | None = original.strip()
    raw_operations = list(chain or [])
    if all(isinstance(operation, str) for operation in raw_operations):
        operations = [
            operation.strip().lower() for operation in raw_operations
        ]
    else:
        operations = raw_operations
    chain_ok = current is not None
    for operation in operations:
        if not chain_ok or not isinstance(operation, str):
            chain_ok = False
            break
        if not operation:
            chain_ok = False
            break
        assert current is not None
        current = _decode_operation(current, operation)
        chain_ok = current is not None
    recomputed = current if chain_ok else None
    chain_matches = chain_ok and recomputed == candidate
    mechanical_replay = bool(
        chain_matches and _mechanical_encoding_chain(operations)
    )
    evidence = _constraint_evidence(
        candidate,
        known_prefixes,
        known_plaintexts,
        prompt=prompt,
    )
    prefixes = list(evidence["known_prefixes"])
    plaintexts = list(evidence["known_plaintexts"])
    prefix_match = evidence["known_prefix_match"]
    plaintext_match = evidence["known_plaintext_match"]
    flag_like = is_flag_like(candidate)
    constraint_ok = bool(evidence["verified"])
    crib_source = str(evidence["crib_source"])
    verified = bool(chain_matches and constraint_ok)
    if not chain_matches:
        reason = "解码链重放结果与候选不一致"
    elif evidence["constraints_supplied"] and not all(
        value for value in (prefix_match, plaintext_match) if value is not None
    ):
        reason = "候选不满足已知前缀/明文约束"
    elif evidence["constraints_supplied"] and not constraint_ok:
        reason = (
            "解码链重放通过，但给定约束没有出现在题面中"
            f"（crib_source={crib_source}）；猜测的约束不能作为题面证明"
        )
    elif not evidence["constraints_supplied"]:
        if mechanical_replay:
            reason = "纯确定性编码链已通过机械重放；不依赖 flag 形态或已知明文约束"
        else:
            reason = (
                "解码链重放通过；未提供题面约束。含多解步骤的结果需运行期"
                "双向重放与语义质量强验证，否则只能作为 heuristic 候选"
            )
    elif mechanical_replay:
        reason = "解码链与约束一致，且为确定性机械编码链"
    else:
        reason = "解码链与约束一致"
    result: dict[str, object] = {
        "chain_matches": bool(chain_matches),
        "chain": operations,
        "recomputed": recomputed,
        "candidate": candidate,
        "known_prefix_match": prefix_match,
        "known_plaintext_match": plaintext_match,
        "flag_like": flag_like,
        "mechanical_replay": mechanical_replay,
        "crib_source": crib_source,
        "verified": verified,
        "reason": reason,
        "score": score_text(candidate),
    }
    if chain_matches:
        result["crypto_proof"] = {
            "kind": "encoding_chain",
            "ciphertext": original.strip(),
            "candidate": candidate,
            "layers": operations,
            "schema_version": CRYPTO_PROOF_SCHEMA_VERSION,
            "mechanical_replay": mechanical_replay,
            "heuristic_only": bool(not mechanical_replay and not verified),
            "constraint_evidence": evidence,
        }
    return result


def _letters_only(text: str) -> str:
    return "".join(
        char for char in text if char.isalpha() and char.isascii()
    )


def known_prefix_shift(
    text: str,
    known_prefix: str,
    top: int = 5,
) -> list[dict[str, object]]:
    """Derive Caesar shifts from a known plaintext prefix (ASCII letters)."""
    cipher_letters = _letters_only(text)
    plain_letters = _letters_only(known_prefix)
    limit = min(len(cipher_letters), len(plain_letters))
    if limit < 2:
        return []
    shifts = Counter(
        (ord(cipher_letters[index]) - ord(plain_letters[index])) % 26
        for index in range(limit)
    )
    candidates: list[dict[str, object]] = []
    for shift, pairs_matched in shifts.most_common(max(1, min(int(top), 26))):
        candidate = rot(text, -shift)
        match = candidate.startswith(known_prefix)
        reencrypts = rot(candidate, shift) == text
        candidates.append(
            {
                "method": "caesar",
                "shift": shift,
                "text": candidate,
                "score": score_text(candidate),
                "pairs_matched": pairs_matched,
                "pairs_total": limit,
                "consistency": round(pairs_matched / limit, 4),
                "known_prefix_match": bool(match),
                "reencrypts": bool(reencrypts),
                "verified": bool(match and reencrypts),
            }
        )
    candidates.sort(
        key=lambda item: (
            -int(bool(item["verified"])),
            -float(item["consistency"]),
            -float(item["score"]),
            int(item["shift"]),
        )
    )
    return candidates


def vigenere_known_prefix(
    text: str,
    known_prefix: str,
    *,
    max_key_length: int = 20,
    top: int = 5,
) -> list[dict[str, object]]:
    """Use a known prefix to constrain Vigenère columns, then complete by score."""
    cipher_letters = _letters_only(text)
    plain_letters = _letters_only(known_prefix)
    if not cipher_letters or not plain_letters:
        return []
    cipher_indices = [ord(char.lower()) - ord("a") for char in cipher_letters]
    plain_indices = [ord(char.lower()) - ord("a") for char in plain_letters]
    limit = max(1, min(int(max_key_length), len(cipher_letters), 40))
    candidates: list[dict[str, object]] = []
    for key_length in range(1, limit + 1):
        fixed: dict[int, int] = {}
        consistent = True
        for position, plain_index in enumerate(plain_indices):
            if position >= len(cipher_indices):
                break
            shift = (cipher_indices[position] - plain_index) % 26
            key_position = position % key_length
            if key_position in fixed and fixed[key_position] != shift:
                consistent = False
                break
            fixed[key_position] = shift
        if not consistent:
            continue
        key_shifts: list[int] = []
        for key_position in range(key_length):
            if key_position in fixed:
                key_shifts.append(fixed[key_position])
                continue
            column_cipher = "".join(
                chr(ord("a") + cipher_indices[position])
                for position in range(key_position, len(cipher_indices), key_length)
            )
            best_shift = 0
            best_score = float("-inf")
            for shift in range(26):
                score = _vigenere_break_score(rot(column_cipher, -shift))
                if score > best_score:
                    best_score = score
                    best_shift = shift
            key_shifts.append(best_shift)
        key = "".join(chr(ord("a") + shift) for shift in key_shifts)
        candidate = vigenere(text, key, decode=True)
        match = candidate.startswith(known_prefix)
        reencrypts = vigenere(candidate, key, decode=False) == text
        candidates.append(
            {
                "method": "vigenere",
                "key": key,
                "key_length": key_length,
                "text": candidate,
                "score": score_text(candidate),
                "known_prefix_match": bool(match),
                "reencrypts": bool(reencrypts),
                "verified": bool(match and reencrypts),
            }
        )
    candidates.sort(
        key=lambda item: (
            -int(bool(item["verified"])),
            -float(item["score"]),
            int(item["key_length"]),
        )
    )
    return candidates[: max(1, min(int(top), 50))]


def known_plaintext_candidates(
    text: str,
    known_plaintext: str,
    *,
    max_key_length: int = 20,
    top: int = 10,
) -> list[dict[str, object]]:
    """Known-prefix first: Caesar shift candidates plus Vigenère completions."""
    if not known_plaintext:
        return []
    combined = known_prefix_shift(
        text, known_plaintext, top=max(1, min(int(top), 5))
    )
    combined.extend(
        vigenere_known_prefix(
            text,
            known_plaintext,
            max_key_length=max_key_length,
            top=max(1, min(int(top), 10)),
        )
    )
    combined.sort(
        key=lambda item: (
            -int(bool(item["verified"])),
            -int(bool(item["known_prefix_match"])),
            -float(item["score"]),
            str(item["method"]),
            int(item.get("key_length", 0)),
        )
    )
    unique: list[dict[str, object]] = []
    seen_text: set[str] = set()
    for item in combined:
        text_value = str(item["text"])
        if text_value in seen_text:
            continue
        seen_text.add(text_value)
        unique.append(item)
    return unique[: max(1, min(int(top), 50))]


def _normalize_substitution_mapping(mapping: object) -> dict[str, str]:
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("substitution mapping 必须是非空对象")
    normalized: dict[str, str] = {}
    for raw_key, raw_value in mapping.items():
        key = str(raw_key)
        value = str(raw_value)
        if (
            len(key) != 1
            or key.upper() not in string.ascii_uppercase
            or len(value) != 1
            or value.upper() not in string.ascii_uppercase
        ):
            raise ValueError("substitution mapping 的键和值都必须是单个 ASCII 字母")
        upper_key = key.upper()
        upper_value = value.upper()
        if upper_key in normalized and normalized[upper_key] != upper_value:
            raise ValueError("substitution mapping 对同一密文字母给出了多个明文")
        normalized[upper_key] = upper_value
    if len(set(normalized.values())) != len(normalized):
        raise ValueError("substitution mapping 不是一一映射")
    return normalized


def _apply_substitution_mapping(text: str, mapping: dict[str, str]) -> str:
    output: list[str] = []
    for char in text:
        if char.isalpha() and char.isascii():
            mapped = mapping.get(char.upper())
            if mapped is None:
                raise ValueError(f"substitution mapping 未覆盖密文字母 {char}")
            output.append(mapped if char.isupper() else mapped.lower())
        else:
            output.append(char)
    return "".join(output)


def _constraint_evidence(
    candidate: str,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    *,
    prompt: str | None = None,
) -> dict[str, object]:
    prefixes = _normalise_prefixes(known_prefixes)
    plaintexts = _normalise_prefixes(known_plaintexts)
    prefix_match = (
        any(candidate.startswith(prefix) for prefix in prefixes)
        if prefixes
        else None
    )
    plaintext_match = (
        any(candidate.startswith(plaintext) for plaintext in plaintexts)
        if plaintexts
        else None
    )
    constraints = [
        value
        for value in (prefix_match, plaintext_match)
        if value is not None
    ]
    flag_like = is_flag_like(candidate)
    supplied = [*prefixes, *plaintexts]
    if not supplied:
        crib_source = "none"
    elif prompt is not None and all(
        _constraint_in_prompt(prompt, item) for item in supplied
    ):
        crib_source = "prompt"
    else:
        crib_source = "guess"
    verified = (
        bool(constraints)
        and all(constraints)
        and crib_source == "prompt"
    )
    return {
        "flag_like": flag_like,
        "known_prefixes": prefixes,
        "known_plaintexts": plaintexts,
        "known_prefix_match": prefix_match,
        "known_plaintext_match": plaintext_match,
        "constraints_supplied": bool(constraints),
        "crib_source": crib_source,
        "verified": verified,
    }


def _constraint_in_prompt(prompt: str | None, constraint: str) -> bool:
    if not prompt or not constraint:
        return False
    return (
        _compact_text(str(constraint)).lower()
        in _compact_text(str(prompt)).lower()
    )


def _proof_envelope(
    *,
    candidate: str,
    ciphertext: str,
    kind: str,
    parameters: dict[str, object],
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    mechanical_replay: bool = False,
    prompt: str | None = None,
    extra_evidence: dict[str, object] | None = None,
    force_strong: bool = False,
) -> dict[str, object]:
    evidence = _constraint_evidence(
        candidate,
        known_prefixes,
        known_plaintexts,
        prompt=prompt,
    )
    if extra_evidence:
        evidence.update(extra_evidence)
    # An ambiguous transform without a task-grounded constraint is only a
    # heuristic candidate; the runtime gate must not treat it as an exact
    # proof merely because the helper did not ask for a constraint.
    heuristic = bool(heuristic_only or (
        not mechanical_replay and not force_strong and not evidence["verified"]
    ))
    return {
        "candidate": candidate,
        **evidence,
        "schema_version": CRYPTO_PROOF_SCHEMA_VERSION,
        "mechanical_replay": bool(mechanical_replay),
        "heuristic_only": heuristic,
        "crypto_proof": {
            "kind": kind,
            "ciphertext": ciphertext.strip(),
            "candidate": candidate,
            "schema_version": CRYPTO_PROOF_SCHEMA_VERSION,
            "mechanical_replay": bool(mechanical_replay),
            "heuristic_only": heuristic,
            "constraint_evidence": evidence,
            **parameters,
        },
    }


def proof_encoding_chain(
    ciphertext: str,
    layers: list[str] | tuple[str, ...],
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    """Replay an encoding chain and return a runtime-verifiable proof."""
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    operations = [str(item).strip().lower() for item in layers]
    if not operations:
        raise ValueError("layers 至少需要一层")
    current = ciphertext.strip()
    for operation in operations:
        decoded = _decode_operation(current, operation)
        if decoded is None:
            raise ValueError(f"无法按层 {operation!r} 解码当前中间结果")
        current = decoded
    return _proof_envelope(
        candidate=current,
        ciphertext=ciphertext,
        kind="encoding_chain",
        parameters={"layers": operations},
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        mechanical_replay=_mechanical_encoding_chain(operations),
        prompt=prompt,
    )


def proof_substitution(
    ciphertext: str,
    mapping: dict[str, str],
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    """Decrypt with a ciphertext->plaintext mapping and emit a proof."""
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    normalized = _normalize_substitution_mapping(mapping)
    candidate = _apply_substitution_mapping(ciphertext.strip(), normalized)
    return _proof_envelope(
        candidate=candidate,
        ciphertext=ciphertext,
        kind="substitution",
        parameters={"mapping": normalized},
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


def proof_caesar(
    ciphertext: str,
    shift: int,
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    """Decrypt a Caesar cipher. ``shift`` is the encryption shift (A->D = 3)."""
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    normalized_shift = int(shift) % 26
    candidate = rot(ciphertext.strip(), -normalized_shift)
    return _proof_envelope(
        candidate=candidate,
        ciphertext=ciphertext,
        kind="caesar",
        parameters={"shift": normalized_shift},
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


def proof_atbash(
    ciphertext: str,
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    candidate = atbash(ciphertext.strip())
    return _proof_envelope(
        candidate=candidate,
        ciphertext=ciphertext,
        kind="atbash",
        parameters={},
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


def proof_vigenere(
    ciphertext: str,
    key: str,
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    if not isinstance(key, str) or not _letters_only(key):
        raise ValueError("Vigenere key 至少需要一个 ASCII 字母")
    candidate = vigenere(ciphertext.strip(), key, decode=True)
    return _proof_envelope(
        candidate=candidate,
        ciphertext=ciphertext,
        kind="vigenere",
        parameters={"key": key},
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


def proof_rail_fence(
    ciphertext: str,
    rails: int,
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    rails = int(rails)
    if rails < 2 or rails > len(ciphertext.strip()):
        raise ValueError("rails 必须在 2 到密文长度之间")
    candidate = rail_fence_decode(ciphertext.strip(), rails)
    return _proof_envelope(
        candidate=candidate,
        ciphertext=ciphertext,
        kind="rail_fence",
        parameters={"rails": rails},
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


def proof_xor(
    ciphertext_hex: str,
    key_hex: str,
    *,
    candidate_text: str | None = None,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    """Decrypt fixed-key XOR bytes and expose a replayable proof."""
    if not isinstance(ciphertext_hex, str) or not ciphertext_hex.strip():
        raise ValueError("ciphertext_hex 必须是非空十六进制字符串")
    if not isinstance(key_hex, str) or not key_hex.strip():
        raise ValueError("key_hex 必须是非空十六进制字符串")
    cipher_compact = _compact_text(ciphertext_hex)
    key_compact = _compact_text(key_hex)
    if cipher_compact[:2].lower() == "0x":
        cipher_compact = cipher_compact[2:]
    if key_compact[:2].lower() == "0x":
        key_compact = key_compact[2:]
    if not _hex_eligible(cipher_compact) or not _hex_eligible(key_compact):
        raise ValueError("ciphertext_hex 和 key_hex 必须是偶数长度的十六进制字符串")
    raw = bytes.fromhex(cipher_compact)
    key = bytes.fromhex(key_compact)
    if not raw or not any(key):
        raise ValueError("XOR 密文不能为空且 key 不能全为零")
    decoded = _text_from_bytes(bytes(byte ^ key[index % len(key)] for index, byte in enumerate(raw)))
    if decoded is None:
        raise ValueError("XOR 解密结果不是可打印文本；无法生成文本候选 proof")
    if candidate_text is not None and str(candidate_text) != decoded:
        raise ValueError("XOR 解密结果与 candidate_text 不一致")
    return _proof_envelope(
        candidate=decoded,
        ciphertext=cipher_compact.lower(),
        kind="xor",
        parameters={
            "ciphertext_hex": cipher_compact.lower(),
            "key_hex": key_compact.lower(),
            "key_length": len(key),
        },
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


def proof_rsa(
    ciphertext: int,
    e: int,
    n: int,
    plaintext: int,
    *,
    candidate: str | None = None,
    p: int | None = None,
    q: int | None = None,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    heuristic_only: bool = False,
    prompt: str | None = None,
) -> dict[str, object]:
    """Return an RSA modular-exponentiation proof ``pow(m, e, n) == c``."""
    try:
        c = int(ciphertext)
        exponent = int(e)
        modulus = int(n)
        message = int(plaintext)
    except (TypeError, ValueError) as exc:
        raise ValueError("RSA ciphertext/e/n/plaintext 必须是整数") from exc
    if modulus <= 1 or exponent <= 1:
        raise ValueError("RSA 参数要求 n > 1 且 e > 1")
    if c < 0 or c >= modulus:
        raise ValueError("RSA ciphertext 必须在 [0, n) 内")
    if message < 0 or message >= modulus:
        raise ValueError("RSA plaintext 必须在 [0, n) 内")
    if pow(message, exponent, modulus) != c:
        raise ValueError("RSA 校验失败：pow(plaintext, e, n) != ciphertext")
    if (p is None) != (q is None):
        raise ValueError("p 和 q 必须同时提供或同时省略")
    if p is not None and q is not None:
        p = int(p)
        q = int(q)
        if p <= 1 or q <= 1 or p * q != modulus:
            raise ValueError("RSA 的 p*q 必须等于 n")
    raw = long_to_bytes(message)
    if candidate is None:
        decoded = _text_from_bytes(raw)
        candidate = (
            decoded
            if decoded is not None and any(char.isalpha() for char in decoded)
            else str(message)
        )
    parameters: dict[str, object] = {
        "c": c,
        "e": exponent,
        "n": modulus,
        "plaintext": message,
        "ciphertext_hex": format(c, "x"),
    }
    if p is not None and q is not None:
        parameters.update({"p": p, "q": q})
    return _proof_envelope(
        candidate=str(candidate),
        ciphertext=str(c),
        kind="rsa",
        parameters=parameters,
        known_prefixes=known_prefixes,
        known_plaintexts=known_plaintexts,
        heuristic_only=heuristic_only,
        prompt=prompt,
    )


_HEURISTIC_GUIDE: dict[str, dict[str, object]] = {
    "fingerprint_text": {
        "applicable_length": "任意；编码特征越明显越可靠，短字符串容易误报。",
        "languages": "编码层与语言无关；Morse 只支持拉丁字母、数字和有限标点。",
        "false_positive_risks": "Base64 字符集重叠、可打印字节偶然解出文本、纯字母文本被误判为 Base32；必须以实际解码结果和后续重放为准。",
    },
    "frequency": {
        "applicable_length": "英文单表替换通常至少 100 个字母才趋于稳定；<50 个字母只能作弱线索。",
        "languages": "仅 ENGLISH_FREQ 的英语字母频率；其他语言会系统性偏差。",
        "false_positive_risks": "短文本、专有名词、flag/数字/符号、刻意平坦分布会误判；频率从不单独证明明文。",
    },
    "index_of_coincidence": {
        "applicable_length": "英语单表/多表区分建议 >=150 个字母；80-150 仅作参考，<80 基本不可靠。",
        "languages": "英语参考值约 0.066，随机/多表约 0.038；其他语言不同。",
        "false_positive_risks": "短文本波动大；Vigenere 的某些周期可偶然抬高 IoC；不是分类证明。",
    },
    "caesar_bruteforce": {
        "applicable_length": "有已知前缀/flag 形态时 4-8 个字母即可定位；仅凭英文评分建议 >=60 个字母。",
        "languages": "仅对 ASCII 拉丁字母做 26 位移位；语言评分面向英语。",
        "false_positive_risks": "短文本上 score_text 可偶然偏好错误位移；应始终用已知前缀、flag 形态或 verify 证明。",
    },
    "known_prefix_shift": {
        "applicable_length": "至少 3 个已知明文字母更可靠；越短越可能有多个候选 shift。",
        "languages": "与语言无关，但只支持 ASCII 字母对齐。",
        "false_positive_risks": "前缀猜测错误、密文不是 Caesar、非字母字符导致错位；必须检查一致性计数并重放。",
    },
    "vigenere_break": {
        "applicable_length": "英语评分建议 >=150 个字母，稳妥 >=300；key_length 目前最多 20，短文本容易过拟合。",
        "languages": "按英语字母频率和 score_text 评分；非英语文本不可靠。",
        "false_positive_risks": "长 key_length 可以借噪声“拟合”出更好分数；每列样本太少时 Shift 可能错。应以列 IoC、已知前缀和 proof 复核。",
    },
    "vigenere_known_prefix": {
        "applicable_length": "已知前缀至少覆盖多个 key 周期时可靠；覆盖不足会留下未定 key 位。",
        "languages": "与语言无关，但 key/明文必须为 ASCII 字母。",
        "false_positive_risks": "前缀猜测错误或覆盖不足时会有多个 key；应由完整 proof 重放并确认候选满足全部约束。",
    },
    "rail_fence": {
        "applicable_length": "通常需要 >=25 个字母才能靠评分区分 rails；已知 rails 时可短。",
        "languages": "换位不依赖语言，但仍保留原字符；评分语言面向英语。",
        "false_positive_risks": "短文本上 rails 2-4 的候选分数容易接近；必须尝试有界 rails 并用已知格式/前缀验证。",
    },
    "substitution_solver": {
        "applicable_length": "英语单表替换建议 >=150 个字母，>=250 更稳；<60 个字母通常不可靠。",
        "languages": "启发式评分基于内置英语词表训练的 quadgram 与常见词命中；其他拉丁语言需调整统计表。",
        "false_positive_risks": "局部最优、专有名词、数字/符号、短文本、非英语会产生貌似合理但错误的候选；结果带 heuristic_only，只能作为候选假设，不能作为精确交付的 proof。",
    },
    "score_text": {
        "applicable_length": "相对排序用途；短文本方差大，建议 >=80 个字母再依赖趋势。",
        "languages": "面向英语（含少量 COMMON_WORDS）；中文仅获得很弱的可打印/字符奖励。",
        "false_positive_risks": "词表小、常见词偶然命中、可打印随机文本可能获得较高分；永远是排序启发式，绝不是正确性证明。",
    },
}


def heuristic_guide(method: str | None = None) -> dict[str, object]:
    """Return applicability limits and false-positive risks for heuristics."""
    if method is not None:
        key = str(method).strip().lower()
        if key not in _HEURISTIC_GUIDE:
            raise ValueError(f"未知启发式方法: {method!r}")
        return {"method": key, **_HEURISTIC_GUIDE[key]}
    return {
        "methods": {
            name: {"method": name, **info}
            for name, info in _HEURISTIC_GUIDE.items()
        },
        "general_warning": "所有分数都是候选排序启发式；交付精确答案需要可重放 proof 或已知约束验证。",
    }


def _mean_column_index_of_coincidence(letters: list[str], length: int) -> float:
    if length < 1 or len(letters) < length:
        return 0.0
    values = [
        index_of_coincidence("".join(letters[index::length]))
        for index in range(length)
    ]
    return round(sum(values) / len(values), 6)


def classify_cipher(text: str, top: int = 6) -> dict[str, object]:
    """Rank likely encodings/cipher families with explicit heuristic caveats."""
    if not isinstance(text, str):
        raise TypeError("text 必须是字符串")
    value = text.strip()
    if not value:
        raise ValueError("text 不能为空")
    fingerprints = fingerprint_text(value)
    likely_encodings = list(fingerprints["likely_encodings"])  # type: ignore[arg-type]
    letters = [char.lower() for char in value if char.lower() in ENGLISH_FREQ]
    letters_count = len(letters)
    ioc = index_of_coincidence(value)
    base_score = score_text(value)
    candidates: list[dict[str, object]] = []
    warnings: list[str] = []

    for operation in likely_encodings:
        probe = fingerprints.get(operation)
        preview = ""
        if isinstance(probe, dict):
            preview = str(probe.get("preview") or "")
        elif operation == "reverse":
            preview = value[::-1][:120]
        candidates.append(
            {
                "cipher": operation,
                "confidence": 0.85 if len(value) >= 12 else 0.6,
                "evidence": ["fingerprint_text 判定存在可解码/反向改善特征"],
                "preview": preview,
                "applicability": heuristic_guide(
                    "fingerprint_text"
                ),
            }
        )

    classical_allowed = not any(
        operation not in {"reverse"} for operation in likely_encodings
    )
    if classical_allowed and letters_count:
        if letters_count < 60:
            warnings.append(
                f"仅 {letters_count} 个 ASCII 字母：频率/IoC 分类和密码求解都不可靠。"
            )
        caesar_best = caesar_bruteforce(value, top=1)[0]
        caesar_shift = int(caesar_best["shift"])
        caesar_text = str(caesar_best["text"])
        caesar_gain = float(caesar_best["score"]) - base_score
        if is_flag_like(caesar_text) or caesar_gain > 0.8:
            candidates.append(
                {
                    "cipher": "caesar",
                    "confidence": 0.8 if caesar_gain > 2.0 or is_flag_like(caesar_text) else 0.55,
                    "evidence": [
                        f"候选位移 proof_shift={(-caesar_shift) % 26} 的英语评分变化 {caesar_gain:+.2f}",
                        f"候选预览: {caesar_text[:80]}",
                    ],
                    "proof_shift": (-caesar_shift) % 26,
                    "preview": caesar_text[:120],
                    "applicability": heuristic_guide("caesar_bruteforce"),
                }
            )

        atbash_text = atbash(value)
        atbash_gain = score_text(atbash_text) - base_score
        if is_flag_like(atbash_text) or atbash_gain > 0.8:
            candidates.append(
                {
                    "cipher": "atbash",
                    "confidence": 0.7 if atbash_gain > 1.5 or is_flag_like(atbash_text) else 0.5,
                    "evidence": [
                        f"Atbash 后英语评分变化 {atbash_gain:+.2f}",
                        f"候选预览: {atbash_text[:80]}",
                    ],
                    "preview": atbash_text[:120],
                    "applicability": heuristic_guide("fingerprint_text"),
                }
            )

        period_limit = min(12, max(2, letters_count // 1))
        period_iocs = {
            length: _mean_column_index_of_coincidence(letters, length)
            for length in range(2, period_limit + 1)
        }
        if period_iocs:
            best_period, best_ioc = max(
                period_iocs.items(), key=lambda item: (item[1], -item[0])
            )
            if letters_count >= 80 and best_ioc >= 0.055 and ioc < 0.060:
                candidates.append(
                    {
                        "cipher": "vigenere",
                        "confidence": 0.72 if best_ioc >= 0.058 else 0.55,
                        "evidence": [
                            f"周期 {best_period} 的平均列 IoC={best_ioc:.4f}，整体 IoC={ioc:.4f}",
                        ],
                        "suggested_key_length": best_period,
                        "applicability": heuristic_guide("vigenere_break"),
                    }
                )
            elif letters_count >= 80 and ioc < 0.050 and best_ioc >= 0.050:
                warnings.append(
                    f"整体 IoC={ioc:.4f} 偏低，但周期 {best_period} 列 IoC 仅 {best_ioc:.4f}；多表密码证据不足。"
                )

        if letters_count >= 30:
            rail_candidates: list[tuple[int, str, float]] = []
            for rails in range(2, min(8, letters_count) + 1):
                decoded = rail_fence_decode(value, rails)
                gain = score_text(decoded) - base_score
                rail_candidates.append((rails, decoded, gain))
            if rail_candidates:
                best_rails, best_rail_text, best_rail_gain = max(
                    rail_candidates, key=lambda item: (item[2], -item[0])
                )
                if best_rail_gain > 0.8 or is_flag_like(best_rail_text):
                    candidates.append(
                        {
                            "cipher": "rail_fence",
                            "confidence": 0.65 if best_rail_gain > 2.0 or is_flag_like(best_rail_text) else 0.45,
                            "evidence": [
                                f"rails={best_rails} 候选评分变化 {best_rail_gain:+.2f}",
                                f"候选预览: {best_rail_text[:80]}",
                            ],
                            "proof_rails": best_rails,
                            "preview": best_rail_text[:120],
                            "applicability": heuristic_guide("rail_fence"),
                        }
                    )

        if letters_count >= 60 and ioc >= 0.055:
            candidates.append(
                {
                    "cipher": "substitution",
                    "confidence": 0.7 if letters_count >= 120 else 0.5,
                    "evidence": [
                        f"整体 IoC={ioc:.4f} 接近英语单表替换；字母数={letters_count}",
                    ],
                    "applicability": heuristic_guide("substitution_solver"),
                }
            )
        elif letters_count >= 60 and 0.045 <= ioc < 0.055:
            warnings.append(
                f"IoC={ioc:.4f} 处于单表/多表边界，不能仅凭频率区分单表替换与 Vigenere。"
            )

    if not candidates:
        candidates.append(
            {
                "cipher": "unknown",
                "confidence": 0.0,
                "evidence": ["当前启发式没有足够特征；需要更多约束或人工假设。"],
                "applicability": heuristic_guide("score_text"),
            }
        )
    candidates.sort(key=lambda item: (-float(item["confidence"]), str(item["cipher"])))
    limit = max(1, min(int(top), 12))
    return {
        "length": len(value),
        "ascii_letters": letters_count,
        "index_of_coincidence": ioc,
        "likely_encodings": likely_encodings,
        "candidates": candidates[:limit],
        "warnings": warnings,
        "notes": [
            "分类结果是待验证假设；交付前请调用 proof helper 并用已知约束复核。",
            "英语/拉丁字母启发式对中文、数字、短文本和人工构造分布可能失真。",
        ],
    }


_SUBSTITUTION_QUADGRAM_PATH = Path(__file__).with_name("english_words.txt")
_SUBSTITUTION_BOUNDARY = 26
_SUBSTITUTION_QUADGRAM_ALPHABET = 27
_SUBSTITUTION_QUADGRAM_TABLE: array | None = None
_SUBSTITUTION_WORDLIST: tuple[str, ...] | None = None
_SUBSTITUTION_WORDSET: set[str] | None = None


def _substitution_wordlist() -> tuple[str, ...]:
    global _SUBSTITUTION_WORDLIST
    if _SUBSTITUTION_WORDLIST is not None:
        return _SUBSTITUTION_WORDLIST
    try:
        words = [
            line.strip().lower()
            for line in _SUBSTITUTION_QUADGRAM_PATH.read_text(encoding="utf-8").splitlines()
            if re.fullmatch(r"[a-z]+", line.strip().lower())
        ]
    except OSError:
        words = []
    if not words:
        words = sorted(COMMON_WORDS)
    _SUBSTITUTION_WORDLIST = tuple(words)
    return _SUBSTITUTION_WORDLIST


def _substitution_words() -> set[str]:
    global _SUBSTITUTION_WORDSET
    if _SUBSTITUTION_WORDSET is None:
        _SUBSTITUTION_WORDSET = set(_substitution_wordlist())
    return _SUBSTITUTION_WORDSET


def _substitution_quadgram_table() -> array:
    """Return an English quadgram log-likelihood table over a-z and space.

    The bundled word list is in approximate frequency order (Google 10k),
    which makes the weights meaningful without a large external dependency.
    """
    global _SUBSTITUTION_QUADGRAM_TABLE
    if _SUBSTITUTION_QUADGRAM_TABLE is not None:
        return _SUBSTITUTION_QUADGRAM_TABLE
    words = _substitution_wordlist()
    counts: Counter[int] = Counter()
    total = 0.0
    for rank, word in enumerate(words):
        weight = 1.0 / math.sqrt(rank + 50.0)
        units = [_SUBSTITUTION_BOUNDARY, *[ord(char) - 97 for char in word], _SUBSTITUTION_BOUNDARY]
        for index in range(len(units) - 3):
            code = 0
            for value in units[index : index + 4]:
                code = code * 27 + value
            counts[code] += weight
            total += weight
    floor = math.log(0.01 / max(total, 1.0))
    table = array("d", [floor]) * (27**4)
    for code, count in counts.items():
        table[code] = math.log(count / total)
    _SUBSTITUTION_QUADGRAM_TABLE = table
    return table


def _substitution_stats(text: str) -> tuple[list[int], list[int]]:
    letters = [ord(char) - 97 for char in text.lower() if char in string.ascii_lowercase]
    counts = [0] * 26
    for index in letters:
        counts[index] += 1
    return letters, counts


def _substitution_quadgram_counts(text: str) -> list[tuple[int, int, int, int, float]]:
    units: list[int] = []
    in_word = False
    for char in text.lower():
        if char in string.ascii_lowercase:
            if not units:
                units.append(_SUBSTITUTION_BOUNDARY)
            units.append(ord(char) - 97)
            in_word = True
        elif in_word:
            units.append(_SUBSTITUTION_BOUNDARY)
            in_word = False
    if not units:
        return []
    if units[-1] != _SUBSTITUTION_BOUNDARY:
        units.append(_SUBSTITUTION_BOUNDARY)
    counts: Counter[tuple[int, int, int, int]] = Counter(
        tuple(units[index : index + 4]) for index in range(len(units) - 3)
    )
    return [
        (first, second, third, fourth, float(count))
        for (first, second, third, fourth), count in counts.items()
    ]


def _substitution_score(
    mapping: list[int],
    quadgrams: list[tuple[int, int, int, int, float]],
    tokens: list[tuple[int, ...]] | None = None,
) -> float:
    table = _substitution_quadgram_table()
    score = 0.0
    for first, second, third, fourth, count in quadgrams:
        plain_first = mapping[first] if first < 26 else 26
        plain_second = mapping[second] if second < 26 else 26
        plain_third = mapping[third] if third < 26 else 26
        plain_fourth = mapping[fourth] if fourth < 26 else 26
        code = (
            ((plain_first * 27 + plain_second) * 27 + plain_third) * 27
            + plain_fourth
        )
        score += count * table[code]
    if tokens:
        words = _substitution_words()
        lexicon_bonus = 0.0
        for token in tokens:
            candidate = "".join(chr(97 + mapping[index]) for index in token)
            if candidate in words:
                lexicon_bonus += 2.0 + 0.15 * len(candidate)
        score += lexicon_bonus
    return score


def _substitution_tokens(text: str) -> list[tuple[int, ...]]:
    tokens: list[tuple[int, ...]] = []
    current: list[int] = []
    for char in text.lower():
        if char in string.ascii_lowercase:
            current.append(ord(char) - 97)
        elif current:
            tokens.append(tuple(current))
            current = []
    if current:
        tokens.append(tuple(current))
    return tokens


def _apply_substitution_list(text: str, mapping: list[int]) -> str:
    output: list[str] = []
    for char in text:
        if char.isalpha() and char.isascii():
            index = mapping[ord(char.lower()) - 97]
            plain = chr(97 + index)
            output.append(plain.upper() if char.isupper() else plain)
        else:
            output.append(char)
    return "".join(output)


def _substitution_locks(
    cipher_letters: list[int],
    known_prefixes: str | list[str] | tuple[str, ...] | None,
) -> dict[int, int]:
    locks: dict[int, int] = {}
    for prefix in _normalise_prefixes(known_prefixes):
        plain_letters = [
            ord(char) - 97
            for char in prefix.lower()
            if char in string.ascii_lowercase
        ]
        if not plain_letters:
            continue
        if len(plain_letters) > len(cipher_letters):
            raise ValueError("known_prefixes 的字母数超过密文字母数")
        for cipher_letter, plain_letter in zip(cipher_letters, plain_letters):
            if cipher_letter in locks and locks[cipher_letter] != plain_letter:
                raise ValueError("known_prefixes 对同一密文字母给出了不同明文字母")
            if plain_letter in locks.values():
                other = next(
                    index for index, value in locks.items() if value == plain_letter
                )
                if other != cipher_letter:
                    raise ValueError("known_prefixes 要求两个密文字母映射到同一个明文字母")
            locks[cipher_letter] = plain_letter
    return locks


def _frequency_substitution_mapping(
    counts: list[int],
    present: list[int],
    locks: dict[int, int],
) -> list[int]:
    plain_by_frequency = sorted(
        range(26), key=lambda index: (-ENGLISH_FREQ[chr(97 + index)], index)
    )
    cipher_by_frequency = sorted(
        present, key=lambda index: (-counts[index], index)
    )
    mapping = [-1] * 26
    for cipher_index, plain_index in locks.items():
        mapping[cipher_index] = plain_index
    used_plain = set(locks.values())
    remaining_cipher = [
        index for index in cipher_by_frequency if index not in locks
    ]
    remaining_plain = [
        index for index in plain_by_frequency if index not in used_plain
    ]
    for cipher_index, plain_index in zip(remaining_cipher, remaining_plain):
        mapping[cipher_index] = plain_index
    fallback_cipher = [index for index in range(26) if mapping[index] == -1]
    fallback_plain = [index for index in range(26) if index not in mapping]
    for cipher_index, plain_index in zip(fallback_cipher, fallback_plain):
        mapping[cipher_index] = plain_index
    return mapping


def solve_substitution(
    text: str,
    *,
    known_prefixes: str | list[str] | tuple[str, ...] | None = None,
    known_plaintexts: str | list[str] | tuple[str, ...] | None = None,
    iterations: int = 6000,
    restarts: int = 8,
    top: int = 3,
    seed: int = 0,
) -> dict[str, object]:
    """Heuristically solve a monoalphabetic substitution cipher.

    This is a simulated-annealing search over an English quadgram model built
    from a bundled frequency-ordered word list.  Its score is a ranking
    heuristic, not proof of correctness; every candidate is marked
    ``heuristic_only``.  Supply known prefix/plaintext constraints whenever
    they exist.
    """
    if not isinstance(text, str):
        raise TypeError("text 必须是字符串")
    value = text.strip()
    if not value:
        raise ValueError("text 不能为空")
    cipher_letters, counts = _substitution_stats(value)
    quadgrams = _substitution_quadgram_counts(value)
    tokens = _substitution_tokens(value)
    letter_count = len(cipher_letters)
    if letter_count < 2:
        raise ValueError("至少需要两个 ASCII 字母")
    present = [index for index, count in enumerate(counts) if count]
    locks = _substitution_locks(cipher_letters, known_prefixes)
    locked_cipher = set(locks)
    unlocked = [index for index in present if index not in locked_cipher]
    if len(unlocked) < 2:
        raise ValueError("可交换的密文字母不足两个；请提供更少的已知前缀")
    iterations = max(1, min(int(iterations), 50000))
    restarts = max(1, min(int(restarts), 12))
    top = max(1, min(int(top), 10))
    frequency_mapping = _frequency_substitution_mapping(counts, present, locks)
    results: list[tuple[float, list[int], str]] = []
    for restart in range(restarts):
        rng = random.Random(int(seed) + restart * 7919)
        mapping = frequency_mapping.copy()
        if restart:
            values = [mapping[index] for index in unlocked]
            rng.shuffle(values)
            for cipher_index, plain_index in zip(unlocked, values):
                mapping[cipher_index] = plain_index
        current_score = _substitution_score(mapping, quadgrams, tokens)
        best_mapping = mapping.copy()
        best_score = current_score
        start_temperature = 45.0
        end_temperature = 0.05
        for step in range(iterations):
            left, right = rng.sample(unlocked, 2)
            mapping[left], mapping[right] = mapping[right], mapping[left]
            proposed_score = _substitution_score(mapping, quadgrams, tokens)
            delta = proposed_score - current_score
            temperature = start_temperature * (
                (end_temperature / start_temperature) ** (step / max(1, iterations - 1))
            )
            if delta >= 0 or rng.random() < math.exp(delta / max(temperature, 1e-9)):
                current_score = proposed_score
                if current_score > best_score:
                    best_score = current_score
                    best_mapping = mapping.copy()
            else:
                mapping[left], mapping[right] = mapping[right], mapping[left]

        candidate_mapping = best_mapping.copy()
        candidate_score = best_score
        improved = True
        while improved:
            improved = False
            for index, left in enumerate(unlocked):
                for right in unlocked[index + 1:]:
                    probe = candidate_mapping.copy()
                    probe[left], probe[right] = probe[right], probe[left]
                    score = _substitution_score(probe, quadgrams, tokens)
                    if score > candidate_score + 1e-9:
                        candidate_mapping = probe
                        candidate_score = score
                        improved = True
        candidate_text = _apply_substitution_list(value, candidate_mapping)
        results.append((candidate_score, candidate_mapping, candidate_text))

    def length_quality(item: tuple[float, list[int], str]) -> float:
        mapping_score, _, candidate_text = item
        tokens = re.findall(r"[a-z]+", candidate_text.lower())
        common = sum(1 for token in tokens if token in COMMON_WORDS)
        return (
            mapping_score
            + 0.35 * score_text(candidate_text)
            + 4.0 * min(common, 20)
        )

    results.sort(key=length_quality, reverse=True)
    unique: list[dict[str, object]] = []
    seen: set[str] = set()
    warnings: list[str] = []
    if letter_count < 60:
        warnings.append(
            f"仅 {letter_count} 个字母：单表替换求解通常不可靠，只能作为候选假设。"
        )
    for mapping_score, mapping, candidate_text in results:
        if candidate_text in seen:
            continue
        seen.add(candidate_text)
        evidence = _constraint_evidence(
            candidate_text, known_prefixes, known_plaintexts
        )
        normalized = {
            chr(97 + cipher_index).upper(): chr(97 + plain_index).upper()
            for cipher_index, plain_index in enumerate(mapping)
        }
        envelope = _proof_envelope(
            candidate=candidate_text,
            ciphertext=value,
            kind="substitution",
            parameters={"mapping": normalized},
            known_prefixes=known_prefixes,
            known_plaintexts=known_plaintexts,
            heuristic_only=True,
        )
        constraints_matched = evidence.get("verified") is True
        confidence = "medium" if constraints_matched and letter_count >= 60 else "low"
        unique.append(
            {
                **envelope,
                "heuristic_only": True,
                "confidence": confidence,
                "mapping_score": round(mapping_score, 4),
                "quality": round(length_quality((mapping_score, mapping, candidate_text)), 4),
                "score": score_text(candidate_text),
                "decryption_mapping": normalized,
                "notes": [
                    "候选由英语 quadgram/词表启发式搜索产生；高分不等于正确。",
                    "已知前缀只确认局部映射，不能证明整段明文；此结果必须标记为启发式候选。",
                    "交付精确 flag/明文前需独立已知约束或额外的 runtime 验证；否则只能给 partial。",
                ],
            }
        )
        if len(unique) >= top:
            break
    if not unique:
        raise ValueError("无法生成单表替换候选")
    return {
        "method": "substitution_solver",
        "heuristic_only": True,
        "status": "candidate_only",
        "length_letters": letter_count,
        "known_prefixes": _normalise_prefixes(known_prefixes),
        "known_plaintexts": _normalise_prefixes(known_plaintexts),
        "candidates": unique,
        "warnings": warnings,
        "applicability": heuristic_guide("substitution_solver"),
        "general_warning": "求解器只给排序假设；其 proof 只证明映射变换可重放，不证明语义正确。",
    }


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


# ---------------------------------------------------------------------------
# Hill cipher over Z/256 with UTF-8 byte blocks
# ---------------------------------------------------------------------------

# Note: 0x00 is intentionally NOT in the general scoring set. Allowing NUL makes
# a degenerate all-zero key row score 100% on every block and drowns out real rows.
_HILL_ALLOWED_BYTES = frozenset(
    {9, 10, 13}
    | set(range(32, 127))
    | set(range(128, 192))
    | set(range(224, 240))
)
_HILL_ALLOWED_TABLE = bytes(
    1 if value in _HILL_ALLOWED_BYTES else 0 for value in range(256)
)
_HILL_TRAILING_PADDING = "".join(
    chr(value) for value in range(32) if value not in (9, 10, 13)
)
_HILL_ZH_COMMON_WORDS = (
    "的", "了", "在", "是", "和", "与", "及", "中", "为", "对", "将", "把",
    "被", "由", "于", "从", "到", "有", "无", "不", "也", "都", "而", "或",
    "并", "已", "未", "可", "能", "会", "请", "我们", "你们", "他们", "公司",
    "集团", "合同", "交付", "合计", "共计", "总计", "其中", "工作", "时间",
    "问题", "回答", "昨天", "今天", "明天", "今年", "本月", "期间", "数量",
    "备件", "包装", "清单", "入库", "现场", "照片", "记录", "确认", "材料",
    "设备", "系统", "编号", "地址", "电话", "人员", "客户", "用户", "采购",
    "配送", "中心", "需要", "可以", "已经", "完成", "安排", "负责", "联系",
    "通知", "要求", "验收", "签收", "机电", "称重", "仪器", "仪表", "万元",
    "单价", "金额", "收到", "按照", "批次", "第二批", "第一批", "发货", "到货",
    "谢谢", "敬请", "特此", "同志", "朋友", "尊敬", "相关", "业务", "项目",
    "生产", "安装", "调试", "使用", "说明", "如下", "以上", "所有", "每一",
    "每个", "部分", "全部", "其他", "以及", "或者", "因为", "所以", "但是",
    "如果", "然后", "并且", "而且", "虽然", "根据", "按照", "关于", "对于",
)
_HILL_ENTITY_SUFFIXES = (
    "股份有限公司", "有限责任公司", "有限公司", "公司", "集团", "机电", "设备",
    "称重仪", "仪器", "仪表", "采购部", "配送中心", "中心", "工厂", "厂",
    "商店", "超市", "医院", "学校", "大学", "学院", "银行", "支行",
    "研究院", "研究所", "委员会", "镇政府", "政府", "镇", "村", "街道",
    "社区", "店", "馆", "局", "院", "所",
)
_HILL_ENTITY_RE = re.compile(
    r"([\u4e00-\u9fff]{2,6}(?:"
    + "|".join(sorted(_HILL_ENTITY_SUFFIXES, key=len, reverse=True))
    + r"))"
)
_HILL_KNOWN_PLAINTEXT_RE = re.compile(
    r'''(?:已知明文(?:片段|前缀)?|known\s+plaintext(?:\s+prefix)?)\s*'''
    r'''(?:是|为|[:：=]|is)?\s*[`"'“”‘’]?'''
    r'''([^\s，。；,:：、?？!！（）()\[\]【】《》<>`"'“”‘’]{2,80})''',
    re.IGNORECASE,
)
_HILL_TERM_STOPWORDS = frozenset(
    {
        "已知明文", "明文", "密文", "原始明文", "原始密文", "题目", "问题",
        "材料", "加密", "解密", "破译", "分析", "还原", "回答", "答案",
        "格式", "内容", "数据", "文本", "字符串", "给定", "根据", "其中",
        "要求", "如下", "以上", "以下", "这个", "那个", "是否",
    }
)
_HILL_TERM_LEAD_STOP = (
    "这家", "那家", "这个", "那个", "一家", "这家", "上述", "前述", "相关",
    "其中", "贵司", "我们",
)


def _hill_plain_bytes(value: str | bytes | bytearray | memoryview, *, encoding: str = "utf-8") -> bytes:
    if isinstance(value, str):
        return value.encode(encoding)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError("数据必须是 str 或 bytes")


def _hill_last_error(exc: Exception) -> str:
    return str(exc) or exc.__class__.__name__


def _hill_matrix(value: object, name: str = "matrix") -> list[list[int]]:
    if isinstance(value, (str, bytes)) or value is None:
        raise ValueError(f"{name} 必须是 n×n 的整数矩阵")
    try:
        rows = [list(row) for row in value]  # type: ignore[arg-type]
    except TypeError as exc:
        raise ValueError(f"{name} 必须是 n×n 的整数矩阵") from exc
    size = len(rows)
    if size < 2 or size > 8:
        raise ValueError(f"{name} 的阶数必须在 2..8 之间")
    matrix: list[list[int]] = []
    for row in rows:
        if len(row) != size:
            raise ValueError(f"{name} 必须是方阵")
        converted: list[int] = []
        for item in row:
            try:
                converted.append(int(item) % 256)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{name} 的元素必须是整数") from exc
        matrix.append(converted)
    return matrix


def _hill_matrix_mul(left: list[list[int]], right: list[list[int]]) -> list[list[int]]:
    size = len(left)
    return [
        [
            sum(left[row][index] * right[index][column] for index in range(size)) % 256
            for column in range(size)
        ]
        for row in range(size)
    ]


def _hill_solve_square(matrix: list[list[int]], rhs: list[int]) -> list[int] | None:
    """Solve A·x = b (mod 256), returning None if A is not invertible."""
    size = len(matrix)
    if size == 0 or len(rhs) != size or any(len(row) != size for row in matrix):
        return None
    augmented = [
        [int(value) % 256 for value in matrix[row]] + [int(rhs[row]) % 256]
        for row in range(size)
    ]
    for column in range(size):
        pivot = next(
            (row for row in range(column, size) if augmented[row][column] % 2 == 1),
            None,
        )
        if pivot is None:
            return None
        if pivot != column:
            augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        inverse = pow(augmented[column][column] % 256, -1, 256)
        augmented[column] = [
            value * inverse % 256 for value in augmented[column]
        ]
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column] % 256
            if not factor:
                continue
            augmented[row] = [
                (augmented[row][index] - factor * augmented[column][index]) % 256
                for index in range(size + 1)
            ]
    return [augmented[row][size] % 256 for row in range(size)]


def hill_matrix_inverse(matrix: object) -> list[list[int]]:
    """Return the inverse of a Hill key matrix over Z/256.

    A matrix is invertible modulo 256 exactly when its determinant is odd.
    Reversibility therefore requires the matrix to be invertible modulo 2.
    """
    normalized = _hill_matrix(matrix, "matrix")
    size = len(normalized)
    columns: list[list[int]] = []
    for column in range(size):
        basis = [1 if row == column else 0 for row in range(size)]
        solution = _hill_solve_square(normalized, basis)
        if solution is None:
            raise ValueError("矩阵在模 256 下不可逆（行列式必须为奇数）")
        columns.append(solution)
    return [
        [columns[column][row] for column in range(size)]
        for row in range(size)
    ]


def _hill_apply_bytes(data: bytes, matrix: list[list[int]]) -> bytes:
    size = len(matrix)
    if size < 1:
        raise ValueError("Hill 矩阵不能为空")
    if len(data) % size:
        raise ValueError(
            f"数据长度 {len(data)} 不是块大小 {size} 的整数倍"
        )
    output = bytearray()
    for offset in range(0, len(data), size):
        block = data[offset : offset + size]
        for row in matrix:
            output.append(
                sum(coefficient * value for coefficient, value in zip(row, block)) % 256
            )
    return bytes(output)


def hill_apply_matrix(
    data: str | bytes | bytearray | memoryview,
    matrix: object,
    *,
    encoding: str = "utf-8",
) -> bytes:
    """Apply an arbitrary Hill linear map to raw or UTF-8-encoded data.

    This is useful when you have obtained a decrypt matrix directly rather
    than the encryption key. It performs no automatic padding.
    """
    normalized = _hill_matrix(matrix, "matrix")
    raw = _hill_plain_bytes(data, encoding=encoding)
    return _hill_apply_bytes(raw, normalized)


def hill_encrypt(
    plaintext: str | bytes | bytearray | memoryview,
    key_matrix: object,
    *,
    encoding: str = "utf-8",
    pad_byte: int | None = None,
) -> bytes:
    """Encrypt UTF-8 bytes with a Hill key matrix modulo 256.

    The plaintext data must already be a multiple of the key size. If a
    padding byte is desired, pass it explicitly (UTF-8 Chinese plaintexts
    normally use block sizes, not guessed padding). The output is raw bytes;
    base64/hex encoding is a separate presentation concern.
    """
    key = _hill_matrix(key_matrix, "key_matrix")
    data = _hill_plain_bytes(plaintext, encoding=encoding)
    size = len(key)
    remainder = len(data) % size
    if remainder:
        if pad_byte is None:
            raise ValueError(
                f"明文字节长度 {len(data)} 不是块大小 {size} 的整数倍；"
                "如需分块请显式指定 pad_byte 或补齐明文，而不是猜测填充"
            )
        if not isinstance(pad_byte, int) or not 0 <= pad_byte <= 255:
            raise ValueError("pad_byte 必须是 0..255 的整数")
        data += bytes([pad_byte]) * (size - remainder)
    return _hill_apply_bytes(data, key)


def hill_decrypt(
    ciphertext: str | bytes | bytearray | memoryview,
    key_matrix: object,
    *,
    encoding: str | None = None,
) -> bytes:
    """Decrypt Hill ciphertext with the encryption key matrix.

    Strings are decoded using ``encoding`` (or auto-detected as hex/base64/
    base64url/UTF-8 when omitted). Bytes are treated as raw ciphertext bytes.
    """
    raw, _ = _hill_decode_ciphertext(ciphertext, encoding)
    key = _hill_matrix(key_matrix, "key_matrix")
    if len(raw) % len(key):
        raise ValueError(
            f"密文长度 {len(raw)} 不是块大小 {len(key)} 的整数倍"
        )
    inverse = hill_matrix_inverse(key)
    return _hill_apply_bytes(raw, inverse)


def _hill_decode_base64(text: str, *, urlsafe: bool = False) -> bytes | None:
    compact = _compact_text(text)
    if not compact or len(compact) % 4 == 1:
        return None
    padded = compact + "=" * (-len(compact) % 4)
    try:
        if urlsafe:
            return base64.b64decode(padded, altchars=b"-_", validate=True)
        return base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None


def _hill_decode_ciphertext(
    value: str | bytes | bytearray | memoryview,
    encoding: str | None = None,
) -> tuple[bytes, str]:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value), "raw_bytes"
    if not isinstance(value, str):
        raise TypeError("ciphertext 必须是字符串或 bytes")
    text = value.strip()
    if not text:
        raise ValueError("ciphertext 不能为空")
    label = (encoding or "auto").strip().lower().replace("_", "-")
    if label in {"base64", "b64", "base-64"}:
        decoded = _hill_decode_base64(text)
        if decoded is None:
            raise ValueError("ciphertext_encoding=base64，但密文无法解码")
        return decoded, "base64"
    if label in {"base64url", "b64url", "urlsafe-base64"}:
        decoded = _hill_decode_base64(text, urlsafe=True)
        if decoded is None:
            raise ValueError("ciphertext_encoding=base64url，但密文无法解码")
        return decoded, "base64url"
    if label in {"hex", "base16"}:
        if not _hex_eligible(text):
            raise ValueError("ciphertext_encoding=hex，但密文不是合法 hex")
        return bytes.fromhex(_compact_text(text)), "hex"
    if label in {"raw", "latin-1", "latin1"}:
        try:
            return text.encode("latin-1"), "latin-1"
        except UnicodeEncodeError as exc:
            raise ValueError("ciphertext 包含无法用 latin-1 表示的字符") from exc
    if label in {"utf-8", "utf8"}:
        return text.encode("utf-8"), "utf-8"
    if label not in {"auto", ""}:
        raise ValueError(f"不支持的 ciphertext_encoding: {encoding!r}")
    if _hex_eligible(text):
        try:
            raw = bytes.fromhex(_compact_text(text))
            if raw:
                return raw, "hex"
        except ValueError:
            pass
    for urlsafe in (False, True):
        raw = _hill_decode_base64(text, urlsafe=urlsafe)
        if raw is not None:
            return raw, "base64url" if urlsafe else "base64"
    return text.encode("utf-8"), "utf-8"


def _hill_cjk_count(text: str) -> int:
    return sum(1 for char in text if "\u4e00" <= char <= "\u9fff")


def utf8_chinese_quality(value: str | bytes | bytearray | memoryview) -> dict[str, object]:
    """Report whether bytes decode to convincing Chinese UTF-8 plaintext.

    Trailing C0 control bytes are accepted as likely block padding and
    stripped before judging printability, but they are never silently
    removed from the actual cipher candidate. Internal controls, invalid
    UTF-8, or mostly non-Han text make the candidate invalid.
    """
    if isinstance(value, str):
        try:
            raw = value.encode("utf-8")
            full_text = value
            strict = True
        except UnicodeEncodeError:
            raw = b""
            full_text = ""
            strict = False
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        try:
            full_text = raw.decode("utf-8")
            strict = True
        except UnicodeDecodeError:
            full_text = ""
            strict = False
    else:
        raise TypeError("value 必须是 str 或 bytes")

    reasons: list[str] = []
    if not strict:
        reasons.append("UTF-8 严格解码失败")
    padding_chars = 0
    visible = ""
    visible_chars = 0
    cjk_chars = 0
    cjk_ratio = 0.0
    printable_ratio = 0.0
    common_hits = 0
    if strict:
        visible = full_text.rstrip(_HILL_TRAILING_PADDING)
        padding_chars = len(full_text) - len(visible)
        visible_chars = len(visible)
        cjk_chars = _hill_cjk_count(visible)
        cjk_ratio = cjk_chars / visible_chars if visible_chars else 0.0
        printable = sum(
            1
            for char in visible
            if char.isprintable() or char in "\r\n\t"
        )
        printable_ratio = printable / visible_chars if visible_chars else 0.0
        common_hits = sum(visible.count(word) for word in _HILL_ZH_COMMON_WORDS)
        if visible_chars < 2:
            reasons.append("明文字符数过少")
        if padding_chars > 16:
            reasons.append(f"疑似伪填充过多（{padding_chars} 个尾部控制字符）")
        if printable_ratio < 0.99:
            reasons.append(f"可打印比例过低（{printable_ratio:.2f}）")
        required_cjk = 2
        if cjk_chars < required_cjk:
            reasons.append("汉字数量不足")
        min_ratio = 0.08 if visible_chars < 20 else 0.20
        if cjk_ratio < min_ratio:
            reasons.append(f"汉字比例过低（{cjk_ratio:.2f}）")
        if visible_chars >= 160 and common_hits < 1:
            reasons.append("未识别到常见中文词汇")

    result: dict[str, object] = {
        "valid": not reasons,
        "strict_utf8": strict,
        "padding_chars": padding_chars,
        "visible_chars": visible_chars,
        "cjk_chars": cjk_chars,
        "cjk_ratio": round(cjk_ratio, 4),
        "printable_ratio": round(printable_ratio, 4),
        "common_word_hits": common_hits,
    }
    if reasons:
        result["reasons"] = reasons
    return result


def _hill_english_wordset() -> set[str]:
    words = set(_substitution_words())
    words.update(COMMON_WORDS)
    return words


def _hill_english_quality(text: str) -> tuple[bool, float, int]:
    """Word-break-based English score for solver early stopping only."""
    words = _hill_english_wordset()
    covered = 0
    total = 0
    for token in re.findall(r"[A-Za-z]+", text):
        token = token.lower()
        length = len(token)
        if not length:
            continue
        total += length
        best = [-1] * (length + 1)
        best[0] = 0
        for index in range(length):
            if best[index] < 0:
                continue
            if best[index] > best[index + 1]:
                best[index + 1] = best[index]
            upper = min(length, index + 14)
            for end in range(index + 1, upper + 1):
                part = token[index:end]
                known = (
                    part in words
                    or (len(part) == 1 and part in {"a", "i"})
                    or (len(part) == 2 and part in _HILL_COMMON_TWO_LETTER_WORDS)
                )
                if known:
                    score = best[index] + (end - index)
                    if score > best[end]:
                        best[end] = score
        if best[length] > 0:
            covered += best[length]
    ratio = covered / total if total else 0.0
    return (total >= 4 and ratio >= 0.6), round(ratio, 4), total


_HILL_COMMON_TWO_LETTER_WORDS = frozenset(
    {
        "am", "an", "as", "at", "be", "by", "do", "go", "he", "if", "in",
        "is", "it", "me", "my", "no", "of", "on", "or", "so", "to", "up",
        "us", "we",
    }
)


def _hill_plaintext_quality(
    text: str,
    prompt: str | None = None,
) -> tuple[bool, str, dict[str, object]]:
    chinese = utf8_chinese_quality(text)
    if chinese["valid"]:
        return True, "chinese", {"chinese": chinese}
    prompt_cjk = _hill_cjk_count(prompt or "")
    english: dict[str, object] = {"ok": False, "ratio": 0.0, "total_letters": 0}
    if prompt_cjk < 8:
        visible = text.rstrip(_HILL_TRAILING_PADDING)
        english_ok, ratio, total = _hill_english_quality(visible)
        english = {
            "ok": english_ok,
            "ratio": ratio,
            "total_letters": total,
        }
        if english_ok:
            return True, "english", {"chinese": chinese, "english": english}
    return False, "none", {"chinese": chinese, "english": english}


def _hill_extract_known_plaintexts(prompt: str) -> list[str]:
    found: list[str] = []
    for match in _HILL_KNOWN_PLAINTEXT_RE.finditer(prompt):
        found.append(match.group(1))
    found.extend(_extract_known_plaintexts(prompt))
    return _unique_strings(found)


def _hill_clean_term(value: str) -> str:
    if not isinstance(value, str):
        return ""
    term = value.strip().strip(
        " \t\r\n`'\"“”‘’「」『』《》()（）[]【】,，。;；:：、!?！？"
    )
    for prefix in _HILL_TERM_LEAD_STOP:
        if term.startswith(prefix) and len(term) - len(prefix) >= 2:
            term = term[len(prefix) :]
            break
    if len(term) < 2 or len(term) > 48:
        return ""
    if term in _HILL_TERM_STOPWORDS:
        return ""
    if not any(char.isalnum() for char in term):
        return ""
    return term


def _hill_prompt_terms(prompt: str) -> list[str]:
    text = str(prompt or "")
    if not text.strip():
        return []
    cleaned = re.sub(r"https?://\S+", " ", text)
    cleaned = re.sub(r"[A-Za-z0-9+/=_\-]{36,}", " ", cleaned)
    raw_terms: list[str] = []
    raw_terms.extend(_hill_extract_known_plaintexts(text))
    raw_terms.extend(_extract_known_prefixes(text))
    raw_terms.extend(match.group(1) for match in _HILL_ENTITY_RE.finditer(cleaned))
    terms = [
        cleaned_term
        for item in raw_terms
        if (cleaned_term := _hill_clean_term(item))
    ]
    return _unique_strings(terms)[:24]


def hill_crib_candidates(prompt: str) -> list[str]:
    """Extract explicit or likely plaintext cribs from a Hill prompt."""
    return _hill_prompt_terms(prompt)


def detect_block_structure(
    data: str | bytes | bytearray | memoryview,
    *,
    widths: tuple[int, ...] | list[int] = (2, 3, 4, 5, 6),
) -> dict[str, object]:
    """Detect ECB-like repeated fixed-size blocks and their alignment.

    Ciphertext collisions are strong evidence of a deterministic fixed-block
    cipher. For n=4 and 440 blocks a true alignment produces many repeated
    blocks while other offsets are accidental. The report remains a
    heuristic: a printable cipher could repeat by chance.
    """
    raw = _hill_plain_bytes(data)
    if len(raw) < 4:
        return {
            "detected": False,
            "length": len(raw),
            "best": None,
            "widths": [],
            "summary": "数据不足，无法检测固定块结构",
        }
    width_values: list[int] = []
    for width in widths:
        try:
            candidate = int(width)
        except (TypeError, ValueError):
            continue
        if 2 <= candidate <= 16 and candidate not in width_values:
            width_values.append(candidate)
    reports: list[dict[str, object]] = []
    for width in width_values:
        offsets: list[dict[str, object]] = []
        for offset in range(width):
            if len(raw) - offset < width:
                blocks: list[bytes] = []
            else:
                blocks = [
                    raw[index : index + width]
                    for index in range(offset, len(raw) - width + 1, width)
                ]
            counts = Counter(blocks)
            block_count = len(blocks)
            duplicate_pairs = sum(
                count * (count - 1) // 2
                for count in counts.values()
                if count > 1
            )
            repeated_blocks = sum(
                count - 1 for count in counts.values() if count > 1
            )
            combined = block_count * (block_count - 1) // 2
            expected = (
                combined / float(256 ** width)
                if combined and width <= 8
                else 0.0
            )
            signal = duplicate_pairs / expected if expected else 0.0
            top_gaps: list[dict[str, int]] = []
            if duplicate_pairs:
                positions: dict[bytes, list[int]] = {}
                for index, block in enumerate(blocks):
                    if counts[block] > 1:
                        positions.setdefault(block, []).append(index)
                gap_counts: Counter[int] = Counter()
                for indices in positions.values():
                    for left in range(len(indices)):
                        for right in range(left + 1, len(indices)):
                            gap_counts[indices[right] - indices[left]] += 1
                top_gaps = [
                    {"gap_blocks": gap, "pair_count": count}
                    for gap, count in gap_counts.most_common(5)
                ]
            offsets.append(
                {
                    "offset": offset,
                    "blocks": block_count,
                    "duplicate_pairs": duplicate_pairs,
                    "duplicate_rate": round(
                        duplicate_pairs / combined if combined else 0.0, 6
                    ),
                    "repeated_blocks": repeated_blocks,
                    "signal": round(signal, 3),
                    "top_gaps": top_gaps,
                }
            )
        if not offsets:
            continue
        best_offset = max(
            offsets,
            key=lambda item: (int(item["duplicate_pairs"]), -int(item["offset"])),
        )
        pair_values = sorted(
            (int(item["duplicate_pairs"]) for item in offsets),
            reverse=True,
        )
        second = pair_values[1] if len(pair_values) > 1 else 0
        best_pairs = int(best_offset["duplicate_pairs"])
        gap = best_pairs - second
        gap_ratio = gap / best_pairs if best_pairs else 0.0
        reports.append(
            {
                "width": width,
                "best_offset": int(best_offset["offset"]),
                "duplicate_pairs": best_pairs,
                "duplicate_rate": best_offset["duplicate_rate"],
                "alignment_gap": gap,
                "alignment_gap_ratio": round(gap_ratio, 4),
                "signal": best_offset["signal"],
                "offsets": offsets,
            }
        )
    eligible = [
        item
        for item in reports
        if int(item["duplicate_pairs"]) >= 2
        and float(item["alignment_gap_ratio"]) >= 0.25
    ]
    if eligible:
        best = max(
            eligible,
            key=lambda item: (
                float(item["alignment_gap_ratio"]),
                float(item["signal"]),
                int(item["width"]),
            ),
        )
        width = int(best["width"])
        offset = int(best["best_offset"])
        pairs = int(best["duplicate_pairs"])
        summary = (
            f"检测到固定块重复：宽 {width} 字节、偏移 {offset}，"
            f"重复块对齐 {pairs} 对（ECB/Hill 类分组密码特征）。"
        )
        detected = True
    else:
        best = None
        detected = False
        summary = "未检测到足够明确的固定块重复结构。"
    return {
        "detected": detected,
        "length": len(raw),
        "best": best,
        "widths": reports,
        "summary": summary,
    }


def _hill_choose_k_rows(
    pairs: list[tuple[list[int], int]],
    size: int,
    cipher_blocks: object,
    allowed_table: object,
    np: object,
    *,
    top_k: int = 3,
) -> list[list[int]]:
    """Recover ranked candidate rows d of D (P = D·C mod 256) from crib equations.

    Pure-Python GF(2) elimination first picks linearly independent rows (so
    selected square subsets are guaranteed to have odd determinant), avoiding
    combinatorial numpy retries on wrong offsets.  For rank `size-1` subsets the
    solution is an affine line ``x_p + t * v_h`` (t in Z/256) — NOT the line
    through the origin ``t * (x_p + v_h)``.  Remaining equations filter t
    before text-byte scoring ranks the survivors on all ciphertext blocks.
    Short cribs can leave several valid `t` values; returning up to `top_k`
    distinct rows per free-column parametrization lets the caller disambiguate
    via full-matrix invertibility and strict UTF-8 verification.
    """
    if len(pairs) < size - 1:
        return []

    basis: dict[int, list[int]] = {}
    independent: list[tuple[list[int], int]] = []
    for pair in pairs:
        cur = [int(value) & 1 for value in pair[0]]
        for col in sorted(basis):
            if cur[col]:
                cur = [a ^ b for a, b in zip(cur, basis[col])]
        if not any(cur):
            continue
        piv = next(index for index, bit in enumerate(cur) if bit)
        basis[piv] = cur
        independent.append(pair)
        if len(independent) >= size:
            break
    if len(independent) < size - 1:
        return []

    cipher_t = np.asarray(cipher_blocks, dtype=np.int64).T
    table = np.asarray(allowed_table, dtype=np.uint8)

    def _ranked_rows(candidates: object) -> list[tuple[int, list[int]]]:
        if len(candidates) == 0:
            return []
        decrypted = (candidates @ cipher_t) % 256
        scores = table[decrypted.astype(np.uint8)].sum(axis=1)
        order = np.argsort(-scores, kind="stable")
        ranked: list[tuple[int, list[int]]] = []
        seen_local: set[tuple[int, ...]] = set()
        for idx in order.tolist():
            row = candidates[idx].tolist()
            key = tuple(row)
            if key in seen_local:
                continue
            seen_local.add(key)
            ranked.append((int(scores[idx]), row))
            if len(ranked) >= 2:
                break
        return ranked

    if len(independent) >= size:
        matrix = [
            [int(value) % 256 for value in independent[i][0]]
            for i in range(size)
        ]
        rhs = [int(independent[i][1]) % 256 for i in range(size)]
        solution = _hill_solve_square(matrix, rhs)
        if solution is not None and all(
            sum(solution[j] * (int(vector[j]) % 256) for j in range(size)) % 256
            == int(value) % 256
            for vector, value in pairs
        ):
            return [solution]
        # Inconsistent square subset (wrong offset); fall through to affine check.

    basis_rows = independent[: size - 1]
    scored_pool: dict[tuple[int, ...], int] = {}
    for free_column in range(size):
        columns = [column for column in range(size) if column != free_column]
        matrix = [
            [int(pair[0][column]) % 256 for column in columns]
            for pair in basis_rows
        ]
        b_vec = [int(pair[1]) % 256 for pair in basis_rows]
        a_free = [int(pair[0][free_column]) % 256 for pair in basis_rows]
        part = _hill_solve_square(matrix, b_vec)
        hom = _hill_solve_square(matrix, [(-value) % 256 for value in a_free])
        if part is None or hom is None:
            continue
        p_vec = [0] * size
        v_vec = [0] * size
        for position, column in enumerate(columns):
            p_vec[column] = part[position] % 256
            v_vec[column] = hom[position] % 256
        v_vec[free_column] = 1
        ts = np.arange(256, dtype=np.int64)
        candidate_array = (
            ts[:, None] * np.asarray(v_vec, dtype=np.int64)[None, :]
            + np.asarray(p_vec, dtype=np.int64)[None, :]
        ) % 256
        for vector, value in pairs:
            mask = (
                (candidate_array @ np.asarray(vector, dtype=np.int64)) % 256
            ) == (int(value) % 256)
            if not bool(mask.any()):
                break
            candidate_array = candidate_array[mask]
        else:
            for score, row in _ranked_rows(candidate_array):
                key = tuple(row)
                if key not in scored_pool or score > scored_pool[key]:
                    scored_pool[key] = score
    ordered = sorted(scored_pool.items(), key=lambda item: item[1], reverse=True)
    return [list(key) for key, _score in ordered[:top_k]]


def _hill_choose_k_row(
    pairs: list[tuple[list[int], int]],
    size: int,
    cipher_blocks: object,
    allowed_table: object,
    np: object,
) -> list[int] | None:
    """Backward-compatible single-row wrapper around `_hill_choose_k_rows`."""
    rows = _hill_choose_k_rows(
        pairs,
        size,
        cipher_blocks,
        allowed_table,
        np,
        top_k=1,
    )
    return rows[0] if rows else None


def hill_split_padding(
    data: bytes | bytearray | memoryview,
    block_size: int,
) -> tuple[bytes, bytes]:
    """Split decrypted block bytes into ``(unpadded_bytes, pad_bytes)``.

    Hill tasks that pad with PKCS#7 (e.g. a trailing ``0x01`` when the UTF-8
    text length is n-1 mod n) or NUL bytes should keep exact block-length
    replay in proofs while returning clean text to the user.  PKCS#7 tail
    bytes are values 1..16 (ASCII control codes), which never appear as the
    last byte of a Chinese character (UTF-8 trailing bytes are >= 0x80).
    """
    raw = bytes(data)
    size = max(1, int(block_size))
    if raw:
        last = raw[-1]
        max_k = min(len(raw), max(16, size))
        if 1 <= last <= max_k and raw[-last:] == bytes([last]) * last:
            head = raw[:-last].rstrip(b"\x00")
            return head, raw[len(head):]
    control = bytes(value for value in range(32) if value not in (9, 10, 13))
    stripped = raw.rstrip(control)
    return stripped, raw[len(stripped):]


def hill_is_valid_padding(tail: bytes, block_size: int) -> bool:
    """Return True when `tail` is plausible PKCS#7 or zero block padding."""
    tail = bytes(tail)
    if not tail:
        return True
    count = len(tail)
    if count <= max(16, int(block_size) * 2) and tail == bytes([count]) * count:
        return True
    return all(value == 0 for value in tail)


def hill_crib_solve(
    cipher_bytes: str | bytes | bytearray | memoryview,
    crib: str | bytes | bytearray | None = None,
    *,
    widths: tuple[int, ...] | list[int] = (2, 3, 4, 5),
    ciphertext_encoding: str | None = None,
    prompt: str | None = None,
) -> dict[str, object]:
    """Solve a Hill ECB ciphertext with a crib (mod 256, UTF-8 byte blocks).

    Handles Z/256 ring non-field cases via (n-1)-equation affine lines, strips
    PKCS#7/NUL tail padding into clean ``plaintext``, and keeps full-byte
    re-encryption verification.  Returns the best candidate's fields at the
    top level (backward compatible) plus all verified ``candidates``.
    """
    try:
        import numpy as np
    except ImportError as exc:
        raise RuntimeError("hill_crib_solve 需要 numpy；请使用带 numpy 的 Python") from exc
    raw, used_encoding = _hill_decode_ciphertext(cipher_bytes, ciphertext_encoding)
    if not raw:
        raise ValueError("ciphertext 为空")
    width_values: list[int] = []
    for width in widths:
        try:
            candidate = int(width)
        except (TypeError, ValueError):
            continue
        if 2 <= candidate <= 8 and candidate not in width_values:
            width_values.append(candidate)
    if not width_values:
        raise ValueError("widths 必须包含 2..8 的候选块大小")

    crib_candidates: list[tuple[str, bytes]] = []
    if crib is not None:
        crib_bytes = _hill_plain_bytes(crib)
        if not crib_bytes:
            raise ValueError("crib 不能为空")
        crib_candidates.append(("provided", crib_bytes))
    if prompt:
        for candidate in hill_crib_candidates(prompt)[:6]:
            produced = candidate.encode("utf-8")
            if produced and all(existing != produced for _, existing in crib_candidates):
                crib_candidates.append((candidate, produced))
    if not crib_candidates:
        return {
            "found": False,
            "widths_tried": width_values,
            "note": "未提供 crib，题面中也未提取到明确的已知明文/实体片段",
        }

    detected = detect_block_structure(raw, widths=width_values)
    detected_width = None
    best = detected.get("best")
    if isinstance(best, dict):
        try:
            detected_width = int(best["width"])
        except (TypeError, ValueError, KeyError):
            detected_width = None
    ordered_widths = (
        ([detected_width] if detected_width in width_values else [])
        + [width for width in width_values if width != detected_width]
    )
    allowed_table = np.frombuffer(_HILL_ALLOWED_TABLE, dtype=np.uint8)
    found_items: list[dict[str, object]] = []
    seen_plain: set[str] = set()
    identity_widths = {
        width: [[1 if r == c else 0 for c in range(width)] for r in range(width)]
        for width in ordered_widths
    }

    for width in ordered_widths:
        if len(raw) % width:
            continue
        cipher_blocks = (
            np.frombuffer(raw, dtype=np.uint8).reshape(-1, width).astype(np.int64)
        )
        block_count = int(cipher_blocks.shape[0])
        min_row_ratio = 0.80 if block_count >= 20 else 0.65
        for _source, crib_bytes in crib_candidates:
            crib_length = len(crib_bytes)
            if crib_length < width - 1:
                continue
            pair_limit = min(crib_length, max(width * 4, 24))
            for start in range(0, len(raw) - crib_length + 1):
                row_options: list[list[list[int]]] = []
                possible = True
                for row_index in range(width):
                    pairs: list[tuple[list[int], int]] = []
                    for offset_in_crib in range(crib_length):
                        global_index = start + offset_in_crib
                        if global_index % width == row_index:
                            pairs.append(
                                (
                                    cipher_blocks[global_index // width].tolist(),
                                    int(crib_bytes[offset_in_crib]),
                                )
                            )
                    chosen_list = _hill_choose_k_rows(
                        pairs,
                        width,
                        cipher_blocks,
                        allowed_table,
                        np,
                        top_k=3,
                    )
                    viable = []
                    for chosen in chosen_list:
                        decrypted_row = (
                            np.asarray(chosen, dtype=np.int64) @ cipher_blocks.T
                        ) % 256
                        row_score = int(
                            allowed_table[decrypted_row.astype(np.uint8)].sum()
                        )
                        if row_score >= block_count * min_row_ratio:
                            viable.append(chosen)
                    if not viable:
                        possible = False
                        break
                    row_options.append(viable)
                if not possible:
                    continue
                # Try combinations ordered by closeness to each row's best score
                # (not lexicographic product which only varies the last row).
                index_combos = sorted(
                    product(*[range(len(options)) for options in row_options]),
                    key=lambda idx_tuple: (sum(idx_tuple), idx_tuple),
                )[:24]
                combos_iter = (
                    tuple(row_options[i][idx_combos_col] for i, idx_combos_col in enumerate(choice))
                    for choice in index_combos
                )
                for rows_tuple in combos_iter:
                    rows = [list(row) for row in rows_tuple]
                    if rows == identity_widths[width]:
                        continue
                    try:
                        key_matrix = hill_matrix_inverse(rows)
                    except ValueError:
                        continue
                    if key_matrix == identity_widths[width]:
                        continue
                    decrypt_matrix = rows
                    plain_full = _hill_apply_bytes(raw, decrypt_matrix)
                    if _hill_apply_bytes(plain_full, key_matrix) != raw:
                        continue
                    unpadded, pad_bytes = hill_split_padding(plain_full, width)
                    try:
                        plaintext = unpadded.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if plaintext in seen_plain:
                        continue
                    quality_ok, quality_mode, quality_detail = _hill_plaintext_quality(
                        plaintext,
                        prompt,
                    )
                    if not quality_ok:
                        continue
                    terms = _hill_prompt_terms(prompt) if prompt else []
                    entity_hits = [term for term in terms if term in plaintext]
                    chinese_detail = (
                        quality_detail.get("chinese", {})
                        if isinstance(quality_detail, dict)
                        else {}
                    )
                    cjk_score = float(chinese_detail.get("cjk_ratio", 0.0))
                    seen_plain.add(plaintext)
                    found_items.append(
                        {
                            "found": True,
                            "width": width,
                            "n": width,
                            "offset": start,
                            "crib_used": _source,
                            "ciphertext_encoding": used_encoding,
                            "key_matrix": key_matrix,
                            "decrypt_matrix": decrypt_matrix,
                            "plaintext": plaintext,
                            "raw_plaintext_hex": plain_full.hex(),
                            "padding_hex": pad_bytes.hex(),
                            "quality_mode": quality_mode,
                            "quality": quality_detail,
                            "quality_rank": cjk_score,
                            "prompt_entity_terms": terms,
                            "prompt_entity_hits": entity_hits,
                            "block_structure": {
                                "detected": bool(detected.get("detected")),
                                "best_width": detected_width,
                            },
                        }
                    )
                    break
            if found_items:
                break
        if found_items:
            break

    if found_items:
        found_items.sort(
            key=lambda item: (float(item["quality_rank"]), len(str(item["plaintext"]))),
            reverse=True,
        )
        top = dict(found_items[0])
        top["candidates"] = found_items
        return top
    return {
        "found": False,
        "widths_tried": ordered_widths,
        "ciphertext_encoding": used_encoding,
        "block_structure": {
            "detected": bool(detected.get("detected")),
            "best_width": detected_width,
            "summary": detected.get("summary"),
        },
        "note": (
            "未找到同时满足严格 UTF-8、中文/英文质量与双向重加密的 Hill 候选；"
            "可显式传入更可靠的 crib（如题面出现的公司名/地名/明确已知前缀）后重试。"
        ),
    }


def proof_hill(
    ciphertext: str,
    plaintext: str | bytes | bytearray | None = None,
    key_matrix: object | None = None,
    decrypt_matrix: object | None = None,
    *,
    ciphertext_encoding: str | None = None,
    prompt: str | None = None,
    crib: str | None = None,
    answer_candidate: str | None = None,
    heuristic_only: bool = False,
) -> dict[str, object]:
    """Build a runtime-verifiable Hill proof from a solved matrix and text.

    `candidate` is always the clean (padding-stripped) UTF-8 text.  Exact
    block-length bidirectional replay is preserved via `padding_hex` inside
    `crypto_proof`: ``D·C == candidate_utf8 + pad_bytes`` and ``K·P_pad == C``.
    """
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("ciphertext 必须是非空字符串")
    if prompt is not None:
        compact_prompt = _compact_text(prompt)
        if _compact_text(ciphertext.strip()) not in compact_prompt:
            raise ValueError("proof 的 ciphertext 未出现在题目 prompt 中")
    if key_matrix is None and decrypt_matrix is None:
        raise ValueError("必须提供 key_matrix 或 decrypt_matrix")
    try:
        if key_matrix is not None:
            key = _hill_matrix(key_matrix, "key_matrix")
        else:
            key = hill_matrix_inverse(_hill_matrix(decrypt_matrix, "decrypt_matrix"))
        size = len(key)
        if decrypt_matrix is not None:
            decrypt = _hill_matrix(decrypt_matrix, "decrypt_matrix")
            if len(decrypt) != size:
                raise ValueError("key_matrix 与 decrypt_matrix 阶数不一致")
            if hill_matrix_inverse(decrypt) != key:
                raise ValueError("key_matrix 与 decrypt_matrix 不是互逆矩阵")
        else:
            decrypt = hill_matrix_inverse(key)
    except ValueError:
        raise
    identity = [[1 if row == column else 0 for column in range(size)] for row in range(size)]
    if key == identity:
        raise ValueError("Hill 密钥不能是单位矩阵（没有加密意义）")
    raw, used_encoding = _hill_decode_ciphertext(ciphertext, ciphertext_encoding)
    if not raw or len(raw) % size:
        raise ValueError(f"密文字节长度 {len(raw)} 不是非零整数块大小 {size} 的整数倍")

    # Ground-truth full block decryption (includes any tail padding bytes).
    replayed_plain = _hill_apply_bytes(raw, decrypt)
    unpadded, pad_bytes = hill_split_padding(replayed_plain, size)
    if plaintext is not None:
        if isinstance(plaintext, str):
            given_bytes = plaintext.encode("utf-8")
        elif isinstance(plaintext, (bytes, bytearray, memoryview)):
            given_bytes = bytes(plaintext)
        else:
            raise TypeError("plaintext 必须是 str、bytes 或 None")
        given_clean, _ = hill_split_padding(given_bytes, size)
        if given_clean != unpadded:
            raise ValueError(
                "传入的 plaintext 与用矩阵实际解出的明文不一致；请以矩阵解密结果为准"
            )
    try:
        candidate = unpadded.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Hill 解密后的未填充明文不是严格 UTF-8") from exc
    if not candidate:
        raise ValueError("Hill 解密后的未填充明文为空")
    quality_ok, quality_mode, quality_detail = _hill_plaintext_quality(candidate, prompt)
    if not quality_ok:
        raise ValueError(
            "Hill 明文的独立文本质量校验失败；拒绝把整段不可读字节伪装成精确结果"
        )
    terms = _hill_prompt_terms(prompt) if prompt else []
    entity_hits = [term for term in terms if term in candidate]
    # Bidirectional matrix replay on hundreds of high-entropy bytes + strict
    # UTF-8 quality is already conclusive math proof. Entity-term lists are
    # noisy prompt heuristics and must NOT veto a mathematically exact solve.
    normalized_answer: str | None = None
    if answer_candidate is not None:
        if not isinstance(answer_candidate, str) or not answer_candidate.strip():
            raise ValueError("answer_candidate 必须是非空字符串")
        normalized_answer = answer_candidate.strip()
        if normalized_answer not in candidate:
            raise ValueError("answer_candidate 必须来自解密后的明文")
    return _proof_envelope(
        candidate=candidate,
        ciphertext=ciphertext,
        kind="hill",
        parameters={
            "width": size,
            "n": size,
            "key_matrix": key,
            "decrypt_matrix": decrypt,
            "ciphertext_encoding": used_encoding,
            "ciphertext_bytes_hex": raw.hex(),
            "padding_hex": pad_bytes.hex(),
            "answer_candidate": normalized_answer,
            "quality_mode": quality_mode,
            "prompt_entity_terms": terms,
            "prompt_entity_hits": entity_hits,
            "crib": crib,
        },
        heuristic_only=heuristic_only,
        mechanical_replay=False,
        prompt=prompt,
        extra_evidence={
            "hill_quality": quality_mode,
            "strict_utf8": True,
        },
        force_strong=not heuristic_only,
    )


_HILL_ROW_LIST_RE = re.compile(r"\[\s*-?\d+(?:\s*,\s*-?\d+)+\s*\]")


def extract_ciphertext_token(prompt: str) -> str | None:
    """Extract the exact Base64 or hex ciphertext token from a prompt.

    Never retype ciphertext by hand: feed this returned string straight into
    `proof_hill` / `solve_hill_prompt` so token identity with the prompt is kept.
    """
    if not isinstance(prompt, str) or not prompt:
        return None
    pool = prompt
    block_match = re.search(
        r"密文[^\n:：]{0,12}[:：]\s*([\s\S]+?)(?:\n\s*\n|\n\s*问题|\n\s*问[:：]|$)",
        prompt,
    )
    if block_match:
        pool = block_match.group(1)
    tokens = re.findall(r"[A-Za-z0-9+/]{60,}={0,2}", pool)
    tokens.extend(re.findall(r"\b(?:[0-9a-fA-F]{2}){30,}\b", pool))
    if not tokens and pool is not prompt:
        tokens = re.findall(r"[A-Za-z0-9+/]{60,}={0,2}", prompt)
        tokens.extend(re.findall(r"\b(?:[0-9a-fA-F]{2}){30,}\b", prompt))
    if not tokens:
        return None
    tokens.sort(key=len, reverse=True)
    return tokens[0]


def extract_hill_clues(prompt: str) -> dict[str, object]:
    """Extract optional Hill clues from a prompt.

    Hill task statements vary: some give the key matrix, some give matrix order
    `n` and/or known plaintext, and many give none of them.  Returns whatever
    is explicitly present (`width`, `key_matrix`, `key_role`, `modulus`,
    `known_plaintexts`, `question`) without inventing missing clues.
    """
    import ast

    text = prompt or ""
    width: int | None = None
    for pattern in (
        r"([2-8])\s*阶",
        r"\bn\s*=\s*([2-8])\b",
        r"\b([2-8])\s*[×xX*]\s*\1\b",
        r"块长(?:度)?\s*(?:为|是|[:：=])?\s*([2-8])",
        r"(?:矩阵阶数|阶数|矩阵大小)\s*(?:为|是|[:：=])?\s*([2-8])",
    ):
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            width = int(match.group(1))
            break

    modulus = 256
    mod_match = re.search(r"(?:模\s*|mod(?:ulus)?\s*[:=]?\s*)(\d{2,5})", text, flags=re.IGNORECASE)
    if mod_match:
        modulus = int(mod_match.group(1))

    key_matrix: list[list[int]] | None = None
    key_role = "unknown"
    matrix_position: int | None = None
    row_matches = list(_HILL_ROW_LIST_RE.finditer(text))
    group_start = 0
    while group_start < len(row_matches):
        rows: list[list[int]] = []
        first_pos = row_matches[group_start].start()
        cursor = group_start
        while cursor < len(row_matches):
            match = row_matches[cursor]
            if cursor > group_start:
                between = text[previous_end:match.start()]
                if re.search(r"[^\s,\]\[\d]", between) or len(between) > 80:
                    break
            try:
                row_value = ast.literal_eval(match.group(0))
            except (ValueError, SyntaxError):
                break
            if not isinstance(row_value, list) or not row_value:
                break
            rows.append([int(value) % 256 for value in row_value])
            previous_end = match.end()
            cursor += 1
        size = len(rows[0]) if rows else 0
        if size in range(2, 9) and len(rows) == size:
            key_matrix = rows
            matrix_position = first_pos
            break
        group_start += 1

    if key_matrix is None and width is not None:
        # Flat list like "密钥矩阵：[a0, a1, ..., a_{n*n}]" when row lists are absent.
        for flat_match in re.finditer(r"\[(\s*-?\d+(?:\s*,\s*-?\d+){3,}\s*)\]", text):
            values = [int(part) % 256 for part in flat_match.group(1).split(",")]
            if len(values) == width * width:
                key_matrix = [
                    values[row * width : (row + 1) * width]
                    for row in range(width)
                ]
                matrix_position = flat_match.start()
                break

    if key_matrix is not None and matrix_position is not None:
        prefix = text[max(0, matrix_position - 80) : matrix_position]
        if re.search(r"解密矩阵|逆矩阵|反矩阵|decrypt(?:ion)?\s+matrix|inverse\s+matrix", prefix, flags=re.IGNORECASE):
            key_role = "decryption"
        else:
            key_role = "encryption"

    known_plaintexts = _hill_extract_known_plaintexts(text)
    question_match = re.search(r"(?:^|\n)\s*(?:问题|题目问题|Question)\s*[:：]\s*(.+)", text)
    question = question_match.group(1).strip() if question_match else None
    return {
        "width": width,
        "modulus": modulus,
        "key_matrix": key_matrix,
        "key_role": key_role,
        "known_plaintexts": known_plaintexts,
        "question": question,
    }


def _hill_matrix_apply_mod(
    data: bytes,
    matrix: list[list[int]],
    modulus: int,
) -> bytes:
    """Apply a square matrix modulo an arbitrary modulus to packed integers."""
    size = len(matrix)
    if modulus == 256 and all(0 <= value < 256 for row in matrix for value in row):
        return _hill_apply_bytes(data, matrix)
    # General modulus (e.g. mod 26 letter-based Hill): map input bytes mod M.
    out = bytearray()
    for start in range(0, len(data), size):
        block = [data[index] % modulus for index in range(start, start + size)]
        for row in matrix:
            value = sum(row[col] * block[col] for col in range(size)) % modulus
            out.append(value)
    return bytes(out)


def hill_decrypt_with_key(
    ciphertext: str | bytes,
    key_matrix: object | None = None,
    decrypt_matrix: object | None = None,
    *,
    key_role: str = "auto",
    ciphertext_encoding: str | None = None,
    prompt: str | None = None,
) -> dict[str, object]:
    """Decrypt Hill ciphertext when a key matrix is supplied (mod 256 UTF-8).

    Handles encryption vs decryption matrix ambiguity (`key_role`) and both
    vector conventions (`P = K^{-1} C` column convention and `C_row = P_row K`
    row convention) by trying the candidate orientations and ranking plaintext
    quality, returning a runtime-replayable `proof` for the winning matrix.
    """
    raw, used_encoding = _hill_decode_ciphertext(ciphertext, ciphertext_encoding)
    cipher_text_for_proof = (
        ciphertext.strip()
        if isinstance(ciphertext, str) and ciphertext.strip()
        else base64.b64encode(raw).decode("ascii")
    )
    decrypt_candidates: list[tuple[str, str, list[list[int]], list[list[int]]]] = []
    if decrypt_matrix is not None:
        matrix_d = _hill_matrix(decrypt_matrix, "decrypt_matrix")
        decrypt_candidates.append(("given_decrypt_matrix", "column", matrix_d, hill_matrix_inverse(matrix_d)))
    if key_matrix is not None:
        matrix_k = _hill_matrix(key_matrix, "key_matrix")
        inverse_k = hill_matrix_inverse(matrix_k)
        transpose = lambda m: [[m[c][r] for c in range(len(m))] for r in range(len(m))]
        if key_role in ("auto", "encryption"):
            # Column vector convention C = K·P
            decrypt_candidates.append(("column_key", "column", inverse_k, matrix_k))
            # Row vector convention C_row = P_row·K  <=>  P = (K^{-1})^T·C
            eff_k_row = transpose(matrix_k)
            decrypt_candidates.append(("row_key", "row", transpose(inverse_k), eff_k_row))
        if key_role in ("auto", "decryption"):
            decrypt_candidates.append(("direct_decrypt_matrix", "column", matrix_k, inverse_k))

    seen_matrices: set[tuple[tuple[int, ...], ...]] = set()
    best: dict[str, object] | None = None
    best_score = -1.0
    for label, orientation, matrix_d, matrix_k_eff in decrypt_candidates:
        signature = tuple(tuple(row) for row in matrix_d)
        if signature in seen_matrices:
            continue
        seen_matrices.add(signature)
        try:
            proof_env = proof_hill(
                cipher_text_for_proof,
                None,
                key_matrix=matrix_k_eff,
                decrypt_matrix=matrix_d,
                ciphertext_encoding=used_encoding,
                prompt=prompt,
            )
        except ValueError:
            continue
        candidate = str(proof_env["candidate"])
        inner = proof_env["crypto_proof"]
        quality_detail = inner.get("quality_detail") if isinstance(inner, dict) else None
        # Recompute quality detail dict directly for deterministic ranking.
        chinese = utf8_chinese_quality(candidate)
        score = float(chinese.get("cjk_ratio", 0.0)) * 100.0 + float(chinese.get("common_word_hits", 0)) * 1.5
        if score > best_score:
            best_score = score
            best = {
                "found": True,
                "method": "given_key",
                "orientation_mode": label,
                "vector_convention": orientation,
                "width": len(matrix_k_eff),
                "n": len(matrix_k_eff),
                "key_matrix": inner["key_matrix"],
                "decrypt_matrix": inner["decrypt_matrix"],
                "plaintext": candidate,
                "padding_hex": inner.get("padding_hex", ""),
                "ciphertext_encoding": used_encoding,
                "proof": proof_env,
            }
    if best is not None:
        return best
    raise ValueError(
        "给定密钥/解密矩阵的所有常用方向约定下，解密结果均未通过严格 UTF-8 与文本质量校验；"
        "请检查矩阵是否抄录正确或是否属于其他模数。"
    )


def hill_quantity_claims(plaintext: str) -> list[dict[str, str]]:
    """List numeric+unit claims in a decrypted text with local context.

    Chinese business-style puzzles often plant distractor numbers (e.g. a
    mismatched order's 27 units vs the contracted 30 units).  Returning all
    clauses with numbers helps the model pick the clause that answers the
    question rather than the first number it sees.
    """
    text = str(plaintext or "")
    claims: list[dict[str, str]] = []
    pattern = re.compile(
        r"([0-9]+(?:\.[0-9]+)?|[一二两三四五六七八九十百千万零〇]+)\s*"
        r"(万元|亿元|元|台|个|件|套|户|人|名|千米|公里|米|吨|千克|公斤|克|升|毫升|小时|分钟|个月|年|月|天|日|次|份|箱|包|瓶|张|本|辆|架|座|%)"
    )
    for match in pattern.finditer(text):
        left = max(text.rfind(mark, 0, match.start()) for mark in ("。", "；", "\n", "！", "？")) + 1
        right_candidates = [pos for mark in ("。", "；", "\n", "！", "？") if (pos := text.find(mark, match.end())) != -1]
        right = min(right_candidates) if right_candidates else min(len(text), match.end() + 45)
        left = max(left, match.start() - 28)
        right = min(right, match.end() + 55)
        claims.append(
            {
                "value": match.group(1),
                "unit": match.group(2),
                "context": text[left:right].strip(),
            }
        )
    return claims


def solve_hill_prompt(
    prompt: str,
    *,
    ciphertext: str | None = None,
    crib: str | bytes | None = None,
    key_matrix: object | None = None,
    decrypt_matrix: object | None = None,
    width: int | None = None,
    ciphertext_encoding: str | None = None,
    write_proof_file: str | None = None,
) -> dict[str, object]:
    """One-call Hill solver handling given-key / given-order / crib-only tasks.

    Returns a dict with `found`, `plaintext`, `width`, `key_matrix`,
    `decrypt_matrix`, `ciphertext_used`, `quantity_claims`, and (when strong)
    `proof` ready to print for `<crypto_proof>`.  When `write_proof_file` is
    given, also writes the runtime proof JSON to that path so it can be listed
    in `finish` `outputs` when the task expects files.
    """
    import json as _json
    from pathlib import Path as _Path

    clues = extract_hill_clues(prompt)
    cipher_text = ciphertext.strip() if isinstance(ciphertext, str) and ciphertext.strip() else extract_ciphertext_token(prompt)
    if not cipher_text:
        return {
            "found": False,
            "clues": clues,
            "error": "未从题面提取到 Base64/hex 密文；请通过 ciphertext 参数显式传入密文文本",
        }

    used_key = key_matrix if key_matrix is not None else clues.get("key_matrix")
    used_decrypt = decrypt_matrix
    used_width = width if width is not None else clues.get("width")
    result: dict[str, object]
    if used_key is not None or used_decrypt is not None:
        key_role = clues.get("key_role") if (key_matrix is None and decrypt_matrix is None and isinstance(clues.get("key_role"), str)) else "auto"
        if used_decrypt is not None:
            result = hill_decrypt_with_key(
                cipher_text,
                decrypt_matrix=used_decrypt,
                ciphertext_encoding=ciphertext_encoding,
                prompt=prompt,
            )
        else:
            result = hill_decrypt_with_key(
                cipher_text,
                key_matrix=used_key,
                key_role=str(key_role or "auto"),
                ciphertext_encoding=ciphertext_encoding,
                prompt=prompt,
            )
    else:
        widths = [int(used_width)] if used_width else [2, 3, 4, 5]
        if used_width and int(used_width) not in (2, 3, 4, 5):
            widths.append(4)
        crib_items: list[str | bytes] = []
        if crib is not None:
            crib_items.append(crib)
        else:
            for known in clues.get("known_plaintexts") or []:
                crib_items.append(known)
        last_miss: dict[str, object] | None = None
        for one_crib in (crib_items or [None]):
            solved = hill_crib_solve(
                cipher_text,
                crib=one_crib,
                widths=tuple(dict.fromkeys(widths)),
                ciphertext_encoding=ciphertext_encoding,
                prompt=prompt,
            )
            if solved.get("found"):
                try:
                    proof_env = proof_hill(
                        cipher_text,
                        solved["plaintext"],
                        key_matrix=solved["key_matrix"],
                        decrypt_matrix=solved["decrypt_matrix"],
                        ciphertext_encoding=ciphertext_encoding,
                        prompt=prompt,
                        crib=one_crib if isinstance(one_crib, str) else (one_crib.decode("utf-8", "ignore") if one_crib else None),
                    )
                except ValueError as exc:
                    last_miss = {"found": False, "error": str(exc), "candidate": solved}
                    continue
                solved["method"] = "crib_solve"
                solved["proof"] = proof_env
                solved["ciphertext_used"] = cipher_text
                solved["clues"] = clues
                solved["question"] = clues.get("question")
                solved["quantity_claims"] = hill_quantity_claims(str(solved["plaintext"]))
                if write_proof_file:
                    _Path(write_proof_file).write_text(
                        _json.dumps(proof_env, ensure_ascii=False),
                        encoding="utf-8",
                    )
                return solved
            last_miss = solved
        return {
            "found": False,
            "clues": clues,
            "ciphertext_used": cipher_text,
            "error": "自动 crib 求解未命中；若题目给出了已知明文前缀/开头，请用 crib 参数显式传入",
            "last_attempt": last_miss,
        }

    result["ciphertext_used"] = cipher_text
    result["clues"] = clues
    result["question"] = clues.get("question")
    result["quantity_claims"] = hill_quantity_claims(str(result["plaintext"]))
    if write_proof_file:
        _Path(write_proof_file).write_text(
            _json.dumps(result["proof"], ensure_ascii=False),
            encoding="utf-8",
        )
    return result


__all__ = [
    "ANALYSIS_ONLY_METHODS",
    "CRIB_SOURCES",
    "CRYPTO_PROOF_SCHEMA_VERSION",
    "MECHANICAL_ENCODING_LAYERS",
    "RUNTIME_PROOF_KINDS",
    "atbash",
    "bytes_to_long",
    "caesar_bruteforce",
    "classify_cipher",
    "decode_candidates",
    "extended_gcd",
    "extract_clues",
    "factor_trial",
    "fermat_factor",
    "fingerprint_text",
    "frequency",
    "detect_block_structure",
    "hill_apply_matrix",
    "hill_crib_candidates",
    "hill_crib_solve",
    "hill_decrypt",
    "hill_decrypt_with_key",
    "hill_encrypt",
    "hill_is_valid_padding",
    "hill_matrix_inverse",
    "hill_quantity_claims",
    "hill_split_padding",
    "extract_ciphertext_token",
    "extract_hill_clues",
    "solve_hill_prompt",
    "heuristic_guide",
    "identify_hash",
    "index_of_coincidence",
    "integer_nth_root",
    "is_probable_prime",
    "known_plaintext_candidates",
    "known_prefix_shift",
    "long_to_bytes",
    "modinv",
    "morse_decode",
    "morse_encode",
    "proof_atbash",
    "proof_caesar",
    "proof_encoding_chain",
    "proof_hill",
    "proof_rail_fence",
    "proof_rsa",
    "proof_substitution",
    "proof_vigenere",
    "proof_xor",
    "recursive_decode",
    "rail_fence_decode",
    "rail_fence_encode",
    "repeating_key_xor",
    "rot",
    "rsa_common_modulus",
    "rsa_from_factors",
    "rsa_small_e",
    "rsa_wiener",
    "runtime_proof_schema",
    "score_text",
    "solve_substitution",
    "verify_candidate",
    "vigenere",
    "vigenere_break",
    "vigenere_known_prefix",
    "utf8_chinese_quality",
    "xor_bytes",
    "xor_single_byte",
]
