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
from collections import Counter, deque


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
) -> dict[str, object]:
    """Replay a decode chain and check explicit format/prefix constraints.

    ``chain_matches`` is mechanical proof that the chain transforms the input
    into the candidate. ``verified`` additionally requires a supplied known
    prefix/plaintext or a flag-like shape; a heuristic score is never enough.
    """
    current: str | None = original.strip()
    operations = list(chain or [])
    chain_ok = current is not None
    for operation in operations:
        if not chain_ok or not isinstance(operation, str):
            chain_ok = False
            break
        assert current is not None
        current = _decode_operation(current, operation)
        chain_ok = current is not None
    recomputed = current if chain_ok else None
    chain_matches = chain_ok and recomputed == candidate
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
    flag_like = is_flag_like(candidate)
    constraints = [
        value
        for value in (prefix_match, plaintext_match)
        if value is not None
    ]
    constraint_ok = all(constraints) if constraints else flag_like
    verified = bool(chain_matches and constraint_ok)
    if not chain_matches:
        reason = "解码链重放结果与候选不一致"
    elif constraints and not constraint_ok:
        reason = "候选不满足已知前缀/明文约束"
    elif not constraints and not flag_like:
        reason = "缺少已知格式/前缀约束，且候选非 flag 形态"
    else:
        reason = "解码链与约束一致"
    return {
        "chain_matches": bool(chain_matches),
        "chain": operations,
        "recomputed": recomputed,
        "candidate": candidate,
        "known_prefix_match": prefix_match,
        "known_plaintext_match": plaintext_match,
        "flag_like": flag_like,
        "verified": verified,
        "reason": reason,
        "score": score_text(candidate),
    }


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
