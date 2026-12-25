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
) -> dict[str, object]:
    evidence = _constraint_evidence(
        candidate,
        known_prefixes,
        known_plaintexts,
        prompt=prompt,
    )
    # An ambiguous transform without a task-grounded constraint is only a
    # heuristic candidate; the runtime gate must not treat it as an exact
    # proof merely because the helper did not ask for a constraint.
    heuristic = bool(heuristic_only or (
        not mechanical_replay and not evidence["verified"]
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
    "xor_bytes",
    "xor_single_byte",
]
