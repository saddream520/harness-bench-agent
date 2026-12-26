from __future__ import annotations

import base64
import binascii
import importlib.util
import json
import re
import urllib.parse
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Iterator

from .verification import (
    EvidenceLedger,
    VerificationContext,
    VerifierResult,
    is_partial_answer,
)

_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,31})\{([^{}\r\n]{1,512})\}"
)
_COMPACT_RE = re.compile(r"\s+")
_ASCII_LETTERS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ENCODING_LETTERS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
CRYPTO_PROOF_SCHEMA_VERSION = 3
SUPPORTED_PROOF_SCHEMA_VERSIONS = (2, 3)
SUPPORTED_PROOF_KINDS = (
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
_MECHANICAL_ENCODING_LAYERS = frozenset(
    {"hex", "base64", "base64url", "base32", "base85", "url", "morse"}
)
CRIB_SOURCES = ("prompt", "guess", "none")
STRONG_MIN_WORD_HIT_RATIO = 0.6
STRONG_MIN_LETTERS = 4
_ENGLISH_WORDS_PATH = (
    Path(__file__).resolve().parent
    / "skills_data"
    / "cryptanalysis"
    / "scripts"
    / "english_words.txt"
)
_ENGLISH_WORDS: frozenset[str] | None = None
_SKILL_CRYPTO_KIT: Any = None
_ENGLISH_COMMON_THREE_LETTER_WORDS: frozenset[str] = frozenset()
_ENGLISH_MAX_WORD_LENGTH = 18
# The dictionary is a general word/frequency list and contains single letters
# and abbreviations ("er", "op", ...).  Treating those as independent words
# would let any short string reach a 100% word-hit ratio.  Only real English
# two-letter words and the articles "a"/"i" are allowed as short words.
_ENGLISH_TWO_LETTER_WORDS = frozenset(
    "of to in is on by it or be at as an we us if my do no he up so am me go ok hi".split()
)

_CRYPTO_WORDS = (
    "密文",
    "明文",
    "解密",
    "编码",
    "破译",
    "破密",
    "密码",
    "凯撒",
    "维吉尼亚",
    "栅栏",
    "摩斯",
    "希尔",
    "hill",
    "单表替换",
    "置换",
    "cipher",
    "ciphertext",
    "encrypt",
    "decrypt",
    "decode",
    "base64",
    "base32",
    "hex",
    "caesar",
    "vigenere",
    "atbash",
    "substitution",
    "rail fence",
    "morse",
    "cryptanalysis",
    "ctf",
)
_DECODE_REQUEST_WORDS = (
    "flag",
    "解密",
    "破译",
    "解出",
    "求明文",
    "明文",
    "decode",
    "decrypt",
    "crack",
    "ciphertext",
    "密文",
)

_MORSE = {
    ".-": "A",
    "-...": "B",
    "-.-.": "C",
    "-..": "D",
    ".": "E",
    "..-.": "F",
    "--.": "G",
    "....": "H",
    "..": "I",
    ".---": "J",
    "-.-": "K",
    ".-..": "L",
    "--": "M",
    "-.": "N",
    "---": "O",
    ".--.": "P",
    "--.-": "Q",
    ".-.": "R",
    "...": "S",
    "-": "T",
    "..-": "U",
    "...-": "V",
    ".--": "W",
    "-..-": "X",
    "-.--": "Y",
    "--..": "Z",
    "-----": "0",
    ".----": "1",
    "..---": "2",
    "...--": "3",
    "....-": "4",
    ".....": "5",
    "-....": "6",
    "--...": "7",
    "---..": "8",
    "----.": "9",
    ".-.-.-": ".",
    "--..--": ",",
    "..--..": "?",
    ".----.": "'",
    "-.-.--": "!",
    "-..-.": "/",
    "-.--.": "(",
    "-.--.-": ")",
    ".-...": "&",
    "---...": ":",
    "-.-.-.": ";",
    "-...-": "=",
    ".-.-.": "+",
    "-....-": "-",
    "..--.-": "_",
    ".-..-.": '"',
    "...-..-": "$",
    ".--.-.": "@",
}


def _compact(text: str) -> str:
    return _COMPACT_RE.sub("", str(text))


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


def _rot(text: str, shift: int) -> str:
    output: list[str] = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            output.append(chr((ord(char) - base + int(shift)) % 26 + base))
        else:
            output.append(char)
    return "".join(output)


def _atbash(text: str) -> str:
    output: list[str] = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            output.append(chr(25 - (ord(char) - base) + base))
        else:
            output.append(char)
    return "".join(output)


def _vigenere_decrypt(text: str, key: str) -> str:
    letters = [char.lower() for char in key if char.isalpha() and char.isascii()]
    if not letters:
        raise ValueError("vigenere key 不含 ASCII 字母")
    shifts = [ord(char) - ord("a") for char in letters]
    output: list[str] = []
    position = 0
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            output.append(chr((ord(char) - base - shifts[position % len(shifts)]) % 26 + base))
            position += 1
        else:
            output.append(char)
    return "".join(output)


def _morse_decode(text: str) -> str | None:
    value = text.strip()
    if not value:
        return None
    output: list[str] = []
    for part_index, part in enumerate(value.replace("|", "/").split("/")):
        if part_index:
            output.append(" ")
        for token in part.split():
            if token in _MORSE:
                output.append(_MORSE[token])
            elif token in "{}_":
                output.append(token)
            else:
                return None
    decoded = "".join(output)
    return decoded if any(char.isalnum() for char in decoded) else None


def _decode_layer(text: str, operation: str) -> str | None:
    if not isinstance(operation, str):
        return None
    op = operation.strip().lower()
    value = text.strip()
    if not value:
        return None
    try:
        if op == "reverse":
            return value[::-1] if len(value) > 1 else None
        if op == "atbash":
            return _atbash(value)
        if op in {"rot13", "rot-13"}:
            return _rot(value, 13)
        if op == "hex":
            compact = _compact(value)
            if len(compact) % 2:
                return None
            return _text_from_bytes(bytes.fromhex(compact))
        if op in {"base64", "base64url"}:
            compact = _compact(value)
            if len(compact) % 4 == 1:
                return None
            padded = compact + "=" * (-len(compact) % 4)
            if op == "base64url":
                raw = base64.b64decode(padded, altchars=b"-_", validate=True)
            else:
                raw = base64.b64decode(padded, validate=True)
            return _text_from_bytes(raw)
        if op == "base32":
            compact = _compact(value).upper().rstrip("=")
            if not compact:
                return None
            raw = base64.b32decode(compact + "=" * (-len(compact) % 8))
            return _text_from_bytes(raw)
        if op == "base85":
            raw = base64.b85decode(_compact(value).encode("ascii"))
            return _text_from_bytes(raw)
        if op == "url":
            decoded = urllib.parse.unquote(value)
            return decoded if decoded and decoded != value else None
        if op == "morse":
            return _morse_decode(value)
    except (ValueError, binascii.Error, UnicodeError):
        return None
    return None


def _rail_fence_decode(text: str, rails: int) -> str:
    rails = int(rails)
    if rails < 2:
        raise ValueError("rails 必须 >= 2")
    if rails >= len(text):
        return text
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
    counts = [0] * rails
    for rail in pattern:
        counts[rail] += 1
    chunks: list[list[str]] = []
    position = 0
    for count in counts:
        chunks.append(list(text[position : position + count]))
        position += count
    indices = [0] * rails
    output: list[str] = []
    for rail in pattern:
        output.append(chunks[rail][indices[rail]])
        indices[rail] += 1
    return "".join(output)


def _rail_fence_encode(text: str, rails: int) -> str:
    rails = int(rails)
    if rails < 2:
        raise ValueError("rails 必须 >= 2")
    if rails >= len(text):
        return text
    rows = [[] for _ in range(rails)]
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


def _vigenere_encrypt(text: str, key: str) -> str:
    letters = [
        char.lower()
        for char in key
        if char.isalpha() and char.isascii()
    ]
    if not letters:
        raise ValueError("vigenere key 不含 ASCII 字母")
    shifts = [ord(char) - ord("a") for char in letters]
    output: list[str] = []
    position = 0
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord("A") if char.isupper() else ord("a")
            output.append(
                chr((ord(char) - base + shifts[position % len(shifts)]) % 26 + base)
            )
            position += 1
        else:
            output.append(char)
    return "".join(output)


def _decode_substitution(ciphertext: str, mapping: Any) -> str:
    if not isinstance(mapping, dict):
        raise ValueError("substitution mapping 必须是对象")
    normalized: dict[str, str] = {}
    values: list[str] = []
    for raw_key, raw_value in mapping.items():
        key = str(raw_key)
        value = str(raw_value)
        if len(key) != 1 or key.upper() not in _ASCII_LETTERS:
            raise ValueError("substitution mapping 的键必须是一个字母")
        if len(value) != 1 or value.upper() not in _ASCII_LETTERS:
            raise ValueError("substitution mapping 的值必须是一个字母")
        normalized[key.upper()] = value.upper()
        values.append(value.upper())
    if len(set(values)) != len(values):
        raise ValueError("substitution mapping 不是一一映射")
    output: list[str] = []
    for char in ciphertext:
        if char.isalpha() and char.isascii():
            mapped = normalized.get(char.upper())
            if mapped is None:
                raise ValueError(f"substitution mapping 未覆盖密文字母 {char}")
            output.append(mapped if char.isupper() else mapped.lower())
        else:
            output.append(char)
    return "".join(output)


def _english_words() -> frozenset[str]:
    global _ENGLISH_WORDS
    global _ENGLISH_COMMON_THREE_LETTER_WORDS
    global _ENGLISH_MAX_WORD_LENGTH
    if _ENGLISH_WORDS is not None:
        return _ENGLISH_WORDS
    try:
        entries = [
            line.strip().lower()
            for line in _ENGLISH_WORDS_PATH.read_text(
                encoding="utf-8",
                errors="ignore",
            ).splitlines()
            if line.strip()
        ]
        words = frozenset(entries)
    except OSError:
        entries = []
        words = frozenset()
    _ENGLISH_WORDS = words
    # The list is frequency ordered.  Restrict three-letter dictionary entries
    # to the frequent part so abbreviations such as "abc"/"def" cannot give
    # arbitrary strings an inflated semantic score.
    _ENGLISH_COMMON_THREE_LETTER_WORDS = frozenset(
        word for rank, word in enumerate(entries) if rank < 3000 and len(word) == 3
    )
    if words:
        _ENGLISH_MAX_WORD_LENGTH = max(len(word) for word in words)
    return words


def _word_hit_ratio(text: str) -> tuple[float, int, int]:
    """Measure how many ASCII letters can be segmented into dictionary words."""
    words = _english_words()
    if not words:
        return 0.0, 0, 0
    total = 0
    covered = 0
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
            # Unknown letters are allowed as uncovered characters.
            if best[index] > best[index + 1]:
                best[index + 1] = best[index]
            upper = min(length, index + _ENGLISH_MAX_WORD_LENGTH)
            for end in range(index + 1, upper + 1):
                part = token[index:end]
                if (
                    (len(part) >= 4 and part in words)
                    or (
                        len(part) == 3
                        and part in _ENGLISH_COMMON_THREE_LETTER_WORDS
                    )
                    or (
                        len(part) == 2
                        and part in _ENGLISH_TWO_LETTER_WORDS
                    )
                    or (len(part) == 1 and part in {"a", "i"})
                ):
                    score = best[index] + (end - index)
                    if score > best[end]:
                        best[end] = score
        if best[length] > 0:
            covered += best[length]
    return (covered / total if total else 0.0), covered, total


def _printable_text(text: str) -> bool:
    return bool(text.strip()) and all(
        char.isprintable() or char in "\r\n\t" for char in text
    )


def _semantic_quality(text: str) -> tuple[bool, float, int]:
    if not _printable_text(text):
        return False, 0.0, 0
    ratio, _covered, total = _word_hit_ratio(text)
    return (
        total >= STRONG_MIN_LETTERS and ratio >= STRONG_MIN_WORD_HIT_RATIO,
        ratio,
        total,
    )


def _answer_adopts(answer: str, candidate: str) -> bool:
    candidate = str(candidate or "").strip()
    if not candidate:
        return False
    if candidate in answer:
        return True
    compact_candidate = re.sub(r"[^A-Za-z]", "", candidate)
    if len(compact_candidate) >= STRONG_MIN_LETTERS and re.fullmatch(
        r"[A-Za-z\s]+", candidate
    ):
        compact_answer = re.sub(r"[^A-Za-z]", "", answer)
        if compact_candidate.lower() in compact_answer.lower():
            return True
    return False


def _flag_prefixes(text: str) -> list[str]:
    return [
        match.group(0)
        for match in _FLAG_RE.finditer(text or "")
        if not _is_placeholder_flag(match.group(0))
    ]


def _is_placeholder_flag(value: str) -> bool:
    start = value.find("{")
    end = value.rfind("}")
    if start < 0 or end <= start:
        return False
    body = value[start + 1 : end]
    return (
        "..." in body
        or "…" in body
        or any(ord(char) > 127 for char in body)
    )


def _contains_ciphertext(
    prompt: str,
    ciphertext: str,
    *,
    case_insensitive: bool = False,
) -> bool:
    if not ciphertext:
        return False
    if ciphertext in prompt:
        return True
    compact_cipher = _compact(ciphertext)
    compact_prompt = _compact(prompt)
    if compact_cipher in compact_prompt:
        return True
    if case_insensitive:
        return compact_cipher.lower() in compact_prompt.lower()
    return False


def _hex_bytes(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} 必须是非空十六进制字符串")
    compact = _compact(value)
    if compact[:2].lower() == "0x":
        compact = compact[2:]
    if not compact or len(compact) % 2:
        raise ValueError(f"{label} 必须是偶数长度的十六进制字符串")
    try:
        return bytes.fromhex(compact)
    except ValueError as exc:
        raise ValueError(f"{label} 不是合法十六进制") from exc


def _int_field(proof: dict[str, Any], *names: str) -> int:
    for name in names:
        if name in proof:
            try:
                return int(proof[name])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"proof 的 {name} 必须是整数") from exc
    raise ValueError(f"proof 缺少 {'/'.join(names)}")


def _long_to_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("RSA 明文整数必须非负")
    length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def _canonical_rsa_candidate(message: int) -> str:
    text = _text_from_bytes(_long_to_bytes(message))
    if text is not None and any(char.isalpha() for char in text):
        return text
    return str(message)


def _prompt_mentions_number(prompt: str, value: int) -> bool:
    compact_prompt = _compact(prompt).lower()
    forms = {
        str(value),
        format(value, "x"),
        format(value, "X"),
    }
    return any(form and form.lower() in compact_prompt for form in forms)


def _has_ciphertext_token(text: str) -> bool:
    for token in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text or ""):
        if any(char.isdigit() for char in token) or any(
            char.isupper() for char in token
        ):
            return True
    return False


def _extract_json_objects(text: str) -> Iterator[dict[str, Any]]:
    decoder = json.JSONDecoder()
    position = 0
    while position < len(text):
        start = text.find("{", position)
        if start < 0:
            break
        try:
            value, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            position = start + 1
            continue
        if isinstance(value, dict):
            yield value
        position = max(end, start + 1)


def _walk_proofs(value: Any) -> Iterator[dict[str, Any]]:
    """Yield crypto_proof objects even when a proof is nested in candidates."""
    if isinstance(value, dict):
        proof = value.get("crypto_proof")
        if isinstance(proof, dict):
            yield proof
        for child in value.values():
            yield from _walk_proofs(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_proofs(child)


def _proof_payloads(ledger: EvidenceLedger) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in ledger.records:
        if record.tool != "run_python" or not record.ok:
            continue
        if not re.match(r"exit_code=0(?:\r?\n|$)", record.result):
            continue
        for value in _extract_json_objects(record.result):
            for proof in _walk_proofs(value):
                try:
                    key = json.dumps(
                        proof,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    )
                except (TypeError, ValueError):
                    key = repr(proof)
                if key in seen:
                    continue
                seen.add(key)
                payloads.append(proof)
    return payloads


_HILL_TRAILING_PADDING = "".join(
    chr(value) for value in range(32) if value not in (9, 10, 13)
)
_HILL_CN_DIGITS = {
    "零": 0,
    "〇": 0,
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
}
_HILL_CN_UNITS = {
    "十": 10,
    "百": 100,
    "千": 1000,
    "万": 10000,
    "亿": 100000000,
}
_HILL_FULLWIDTH_DIGITS = str.maketrans("０１２３４５６７８９", "0123456789")
_HILL_FACT_RE = re.compile(
    r"(?<![0-9A-Za-z_])([0-9０-９][0-9０-９,，]*(?:\.[0-9０-９]+)?"
    r"|[零〇一二两三四五六七八九十百千万亿]+)\s*"
    r"(万元|亿元|元|台|个|件|套|户|人|名|千米|公里|米|吨|千克|公斤|克|"
    r"升|毫升|小时|分钟|秒|个月|年|月|天|日|次|份|箱|包|瓶|张|本|辆|架|座|"
    r"平方米|立方米|%)"
)
_HILL_UNIT_ALIASES = {
    "公里": "千米",
    "千克": "公斤",
}


def _skill_crypto_kit() -> Any:
    global _SKILL_CRYPTO_KIT
    if _SKILL_CRYPTO_KIT is None:
        path = _ENGLISH_WORDS_PATH.parent / "crypto_kit.py"
        try:
            spec = importlib.util.spec_from_file_location(
                "_hb_agent_crypto_kit_runtime",
                path,
            )
            if spec is None or spec.loader is None:
                raise ImportError(f"无法加载 {path}")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as exc:  # pragma: no cover - environment dependent
            raise ValueError(f"无法加载 cryptanalysis 运行时辅助模块: {exc}") from exc
        _SKILL_CRYPTO_KIT = module
    return _SKILL_CRYPTO_KIT


def _hill_matrix_value(value: Any, label: str) -> list[list[int]]:
    if not isinstance(value, list):
        raise ValueError(f"{label} 必须是 n×n 的整数矩阵")
    size = len(value)
    if size < 2 or size > 8:
        raise ValueError(f"{label} 的阶数必须在 2..8 之间")
    rows: list[list[int]] = []
    for row in value:
        if not isinstance(row, list) or len(row) != size:
            raise ValueError(f"{label} 必须是方阵")
        converted: list[int] = []
        for item in row:
            if isinstance(item, bool) or not isinstance(item, int):
                raise ValueError(f"{label} 的元素必须是整数")
            converted.append(item % 256)
        rows.append(converted)
    return rows


def _hill_hex_text(text: str) -> bytes | None:
    compact = _COMPACT_RE.sub("", text)
    if not compact or len(compact) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", compact):
        return None
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return None


def _hill_base64_text(text: str, *, urlsafe: bool) -> bytes | None:
    compact = _COMPACT_RE.sub("", text)
    if not compact or len(compact) % 4 == 1:
        return None
    padded = compact + "=" * (-len(compact) % 4)
    try:
        if urlsafe:
            return base64.b64decode(padded, altchars=b"-_", validate=True)
        return base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None


def _hill_cipher_bytes(ciphertext: str, label: str) -> bytes:
    text = str(ciphertext).strip()
    label = str(label or "auto").strip().lower().replace("_", "-")
    if label in {"hex", "base16"}:
        raw = _hill_hex_text(text)
        if raw is None:
            raise ValueError("ciphertext_encoding=hex，但密文不是合法 hex")
        return raw
    if label in {"base64", "b64"}:
        raw = _hill_base64_text(text, urlsafe=False)
        if raw is None:
            raise ValueError("ciphertext_encoding=base64，但密文无法解码")
        return raw
    if label in {"base64url", "b64url"}:
        raw = _hill_base64_text(text, urlsafe=True)
        if raw is None:
            raise ValueError("ciphertext_encoding=base64url，但密文无法解码")
        return raw
    if label in {"latin-1", "latin1"}:
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise ValueError("ciphertext 不能用 latin-1 表示") from exc
    if label in {"utf-8", "utf8"}:
        return text.encode("utf-8")
    if label in {"raw", "raw-bytes"}:
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError:
            return text.encode("utf-8")
    if label not in {"auto", ""}:
        raise ValueError(f"不支持的 Hill ciphertext_encoding: {label!r}")
    raw = _hill_hex_text(text)
    if raw:
        return raw
    for urlsafe in (False, True):
        raw = _hill_base64_text(text, urlsafe=urlsafe)
        if raw:
            return raw
    return text.encode("utf-8")


def _hill_visible_text(candidate: str) -> str:
    return candidate.rstrip(_HILL_TRAILING_PADDING)


def _hill_quality_check(prompt: str, candidate: str) -> str:
    kit = _skill_crypto_kit()
    try:
        quality = kit.utf8_chinese_quality(candidate)
    except Exception as exc:  # pragma: no cover - malformed helper implementation
        raise ValueError(f"Hill 中文质量检查执行失败: {exc}") from exc
    if isinstance(quality, dict) and quality.get("valid") is True:
        mode = "chinese"
    else:
        prompt_cjk = sum(
            1 for char in (prompt or "") if "\u4e00" <= char <= "\u9fff"
        )
        if prompt_cjk >= 8:
            reasons = quality.get("reasons") if isinstance(quality, dict) else None
            detail = "；".join(str(item) for item in reasons) if reasons else ""
            raise ValueError(
                "Hill 明文未通过严格 UTF-8/中文质量检查"
                + (f"（{detail}）" if detail else "")
            )
        ok, ratio, total_letters = _semantic_quality(_hill_visible_text(candidate))
        if not ok:
            raise ValueError(
                f"Hill 明文既不是可靠中文，也不是可靠英文"
                f"（word_ratio={ratio:.2f}, letters={total_letters}）"
            )
        mode = "english"

    # Exact bidirectional matrix replay over hundreds of high-entropy bytes
    # plus strict UTF-8/English quality is already conclusive proof. Prompt
    # entity-term lists are regex heuristics and must not veto exact solves
    # when the question entity happens not to appear verbatim in the body.
    return mode


def _verify_hill_proof(prompt: str, proof: dict[str, Any], candidate: str) -> str:
    kit = _skill_crypto_kit()
    key_value = proof.get("key_matrix")
    decrypt_value = proof.get("decrypt_matrix")
    if key_value is None or decrypt_value is None:
        raise ValueError("hill proof 必须同时提供 key_matrix 与 decrypt_matrix")
    key = _hill_matrix_value(key_value, "key_matrix")
    decrypt = _hill_matrix_value(decrypt_value, "decrypt_matrix")
    size = len(key)
    if len(decrypt) != size:
        raise ValueError("hill proof 的 key_matrix 与 decrypt_matrix 阶数不一致")
    identity = [
        [1 if row == column else 0 for column in range(size)]
        for row in range(size)
    ]
    if key == identity:
        raise ValueError("hill proof 的 key_matrix 不能是单位矩阵")
    try:
        recomputed_decrypt = kit.hill_matrix_inverse(key)
    except ValueError as exc:
        raise ValueError(f"hill proof 的 key_matrix 在模 256 下不可逆: {exc}") from exc
    if recomputed_decrypt != decrypt:
        raise ValueError("hill proof 的 decrypt_matrix 与 key_matrix 不互逆")
    for field in ("width", "n"):
        if proof.get(field) is not None:
            try:
                declared_size = int(proof.get(field))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"hill proof 的 {field} 无效") from exc
            if declared_size != size:
                raise ValueError(f"hill proof 的 {field} 与矩阵阶数不一致")

    ciphertext = str(proof.get("ciphertext") or "")
    raw = _hill_cipher_bytes(
        ciphertext,
        str(proof.get("ciphertext_encoding") or "auto"),
    )
    if not raw:
        raise ValueError("hill proof 解码后的密文为空")
    if len(raw) % size:
        raise ValueError(
            f"hill 密文字节长度 {len(raw)} 不是矩阵阶数 {size} 的整数倍"
        )
    declared_hex = proof.get("ciphertext_bytes_hex")
    if declared_hex is not None:
        if not isinstance(declared_hex, str):
            raise ValueError("hill proof 的 ciphertext_bytes_hex 必须是字符串")
        try:
            declared_raw = bytes.fromhex(declared_hex.strip())
        except ValueError as exc:
            raise ValueError("hill proof 的 ciphertext_bytes_hex 不是合法 hex") from exc
        if declared_raw != raw:
            raise ValueError("hill proof 的 ciphertext_bytes_hex 与实际密文不一致")

    try:
        candidate_bytes = candidate.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("hill 明文不是严格 UTF-8") from exc
    padding_hex = proof.get("padding_hex") or ""
    if not isinstance(padding_hex, str):
        raise ValueError("hill proof 的 padding_hex 必须是字符串")
    try:
        pad_bytes = bytes.fromhex(padding_hex.strip()) if padding_hex.strip() else b""
    except ValueError as exc:
        raise ValueError("hill proof 的 padding_hex 不是合法 hex") from exc
    if pad_bytes:
        if len(pad_bytes) >= len(raw) or not kit.hill_is_valid_padding(pad_bytes, size):
            raise ValueError("hill proof 的 padding_hex 不是合法的 PKCS#7/零字节填充")
    if len(candidate_bytes) + len(pad_bytes) != len(raw):
        raise ValueError(
            f"hill 明文+填充长度 {len(candidate_bytes) + len(pad_bytes)} 与密文字节长度 {len(raw)} 不一致"
        )
    try:
        replayed_plain = kit.hill_apply_matrix(raw, decrypt)
        replayed_cipher = kit.hill_apply_matrix(replayed_plain, key)
    except ValueError as exc:
        raise ValueError(f"hill 重放失败: {exc}") from exc
    if replayed_plain != candidate_bytes + pad_bytes:
        raise ValueError("hill 重放失败：D×C 与 candidate+padding 不一致")
    unpadded_from_replay, _ = kit.hill_split_padding(replayed_plain, size)
    if unpadded_from_replay != candidate_bytes:
        raise ValueError("hill 重放失败：candidate 不等于剥离填充后的实际解密字节")
    if replayed_cipher != raw:
        raise ValueError("hill 重放失败：K×P 与 ciphertext 不一致")

    answer_candidate = proof.get("answer_candidate")
    if answer_candidate is not None:
        if not isinstance(answer_candidate, str) or not answer_candidate.strip():
            raise ValueError("hill proof 的 answer_candidate 必须是非空字符串")
        answer_candidate = answer_candidate.strip()
        if answer_candidate not in candidate:
            raise ValueError("hill proof 的 answer_candidate 未出现在明文 candidate 中")
    return _hill_quality_check(prompt, candidate)


def _hill_number_text_to_decimal(text: str) -> Decimal | None:
    cleaned = text.strip().translate(_HILL_FULLWIDTH_DIGITS)
    if not cleaned:
        return None
    if cleaned[0] in _HILL_CN_DIGITS or cleaned[0] in _HILL_CN_UNITS:
        if all(char in _HILL_CN_DIGITS for char in cleaned):
            return Decimal(
                int("".join(str(_HILL_CN_DIGITS[char]) for char in cleaned))
            )
        total = 0
        section = 0
        number = 0
        for char in cleaned:
            if char in _HILL_CN_DIGITS:
                number = _HILL_CN_DIGITS[char]
            elif char in _HILL_CN_UNITS:
                unit = _HILL_CN_UNITS[char]
                if unit >= 10000:
                    section = (section + number) * unit
                    total += section
                    section = 0
                    number = 0
                else:
                    if number == 0:
                        number = 1
                    section += number * unit
                    number = 0
            else:
                return None
        return Decimal(total + section + number)
    cleaned = cleaned.replace(",", "").replace("，", "")
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return None


def _hill_number_facts(text: str) -> set[tuple[str, str]]:
    facts: set[tuple[str, str]] = set()
    for match in _HILL_FACT_RE.finditer(text or ""):
        value = _hill_number_text_to_decimal(match.group(1))
        if value is None:
            continue
        unit = _HILL_UNIT_ALIASES.get(match.group(2), match.group(2))
        facts.add((format(value.normalize(), "f"), unit))
    return facts


def _answer_adopts_proof(
    answer: str,
    prompt: str,
    proof: dict[str, Any],
    kind: str,
    candidate: str,
) -> bool:
    answer_candidate = proof.get("answer_candidate")
    if isinstance(answer_candidate, str) and answer_candidate.strip():
        answer_candidate = answer_candidate.strip()
        return answer_candidate in answer and answer_candidate in candidate
    if _answer_adopts(answer, candidate):
        return True
    if kind != "hill":
        return False
    # A long Hill plaintext is rarely pasted into the final answer. Accept a
    # numeric fact that comes from the plaintext, not just restated from the
    # prompt, so "30台" can adopt a 590-character decoded document.
    answer_facts = _hill_number_facts(answer)
    if not answer_facts:
        return False
    candidate_facts = _hill_number_facts(candidate)
    prompt_facts = _hill_number_facts(prompt or "")
    return bool((answer_facts & candidate_facts) - prompt_facts)


def _verify_proof(prompt: str, proof: dict[str, Any]) -> tuple[str, str]:
    kind = str(proof.get("kind") or "").strip()
    version = proof.get("schema_version")
    if version is not None:
        try:
            version_number = int(version)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"无效的 crypto proof schema 版本: {version!r}") from exc
        if version_number not in SUPPORTED_PROOF_SCHEMA_VERSIONS:
            raise ValueError(
                f"不支持的 crypto proof schema 版本: {version!r}"
                f"（当前为 {CRYPTO_PROOF_SCHEMA_VERSION}）"
            )
    ciphertext = proof.get("ciphertext")
    candidate = proof.get("candidate")
    if candidate is None:
        candidate = proof.get("candidate_text")
    if not isinstance(ciphertext, str) or not ciphertext:
        raise ValueError("proof 缺少 ciphertext")
    if not isinstance(candidate, str) or not candidate:
        raise ValueError("proof 缺少 candidate")
    prompt_ciphertext_present = _contains_ciphertext(
        prompt,
        ciphertext,
        case_insensitive=kind == "xor",
    )
    if kind == "rsa":
        c_value = _int_field(proof, "c", "ciphertext")
        prompt_ciphertext_present = (
            prompt_ciphertext_present
            or _prompt_mentions_number(prompt, c_value)
        )
    if not prompt_ciphertext_present:
        raise ValueError("proof 的 ciphertext 未出现在题目中")
    mechanical_replay = False
    if kind == "encoding_chain":
        layers = proof.get("layers")
        if not isinstance(layers, list) or not layers:
            raise ValueError("encoding_chain proof 缺少 layers")
        if not all(isinstance(operation, str) and operation.strip() for operation in layers):
            raise ValueError("encoding_chain proof 的 layers 必须是非空字符串")
        normalized_layers = [operation.strip().lower() for operation in layers]
        current = ciphertext
        for operation in normalized_layers:
            decoded = _decode_layer(current, operation)
            if decoded is None:
                raise ValueError(f"encoding_chain 的层 {operation!r} 无法重放")
            current = decoded
        if current != candidate:
            raise ValueError("encoding_chain 重放结果与 candidate 不一致")
        mechanical_replay = all(
            operation in _MECHANICAL_ENCODING_LAYERS
            for operation in normalized_layers
        )
    elif kind == "hill":
        _verify_hill_proof(prompt, proof, candidate)
    elif kind == "substitution":
        decoded = _decode_substitution(ciphertext, proof.get("mapping"))
        if decoded != candidate:
            raise ValueError("substitution 重放结果与 candidate 不一致")
    elif kind == "caesar":
        try:
            shift = int(proof.get("shift"))
        except (TypeError, ValueError):
            raise ValueError("caesar proof 的 shift 无效")
        if not -25 <= shift % 26 <= 25:
            raise ValueError("caesar proof 的 shift 超出范围")
        if _rot(ciphertext, -shift) != candidate:
            raise ValueError("caesar 重放结果与 candidate 不一致")
    elif kind == "atbash":
        if _atbash(ciphertext) != candidate:
            raise ValueError("atbash 重放结果与 candidate 不一致")
    elif kind == "vigenere":
        key = proof.get("key")
        if not isinstance(key, str) or not key:
            raise ValueError("vigenere proof 缺少 key")
        if _vigenere_decrypt(ciphertext, key) != candidate:
            raise ValueError("vigenere 重放结果与 candidate 不一致")
    elif kind == "rail_fence":
        try:
            rails = int(proof.get("rails"))
        except (TypeError, ValueError):
            raise ValueError("rail_fence proof 的 rails 无效")
        if rails < 2 or rails > len(ciphertext):
            raise ValueError("rail_fence proof 的 rails 超出范围")
        if _rail_fence_decode(ciphertext, rails) != candidate:
            raise ValueError("rail_fence 重放结果与 candidate 不一致")
    elif kind == "xor":
        ciphertext_hex = proof.get("ciphertext_hex", ciphertext)
        raw_cipher = _hex_bytes(ciphertext_hex, "ciphertext_hex")
        key_bytes = _hex_bytes(proof.get("key_hex"), "key_hex")
        if not raw_cipher or not key_bytes or not any(key_bytes):
            raise ValueError("xor proof 的 ciphertext 或 key 为空")
        plain_bytes = bytes(
            byte ^ key_bytes[index % len(key_bytes)]
            for index, byte in enumerate(raw_cipher)
        )
        decoded = _text_from_bytes(plain_bytes)
        if decoded is None or decoded != candidate:
            raise ValueError("xor 重放结果与 candidate 不一致")
    elif kind == "rsa":
        try:
            c_value = _int_field(proof, "c", "ciphertext")
            exponent = _int_field(proof, "e")
            modulus = _int_field(proof, "n")
            message = _int_field(proof, "plaintext", "m", "message")
        except ValueError:
            raise
        if modulus <= 1 or exponent <= 1:
            raise ValueError("rsa proof 要求 n > 1 且 e > 1")
        if not 0 <= c_value < modulus:
            raise ValueError("rsa ciphertext 必须在 [0, n) 内")
        if not 0 <= message < modulus:
            raise ValueError("rsa plaintext 必须在 [0, n) 内")
        if pow(message, exponent, modulus) != c_value:
            raise ValueError("rsa 校验失败：pow(plaintext, e, n) != ciphertext")
        p_present = proof.get("p") is not None
        q_present = proof.get("q") is not None
        if p_present != q_present:
            raise ValueError("rsa proof 的 p 与 q 必须同时提供或同时省略")
        if p_present and q_present:
            p_value = _int_field(proof, "p")
            q_value = _int_field(proof, "q")
            if p_value <= 1 or q_value <= 1 or p_value * q_value != modulus:
                raise ValueError("rsa proof 的 p*q 必须等于 n")
        raw_message = _long_to_bytes(message)
        decoded_message = _text_from_bytes(raw_message)
        allowed_candidates = {
            str(message),
            format(message, "x"),
            format(message, "X"),
            raw_message.hex(),
            raw_message.hex().upper(),
        }
        if decoded_message is not None:
            allowed_candidates.add(decoded_message)
        if candidate not in allowed_candidates:
            raise ValueError("rsa proof 的 candidate 与 plaintext 整数明文不一致")
    else:
        raise ValueError(
            f"不支持的 crypto proof kind: {kind!r}；运行时支持 "
            + ", ".join(SUPPORTED_PROOF_KINDS)
        )

    evidence = proof.get("constraint_evidence")
    if evidence is not None and not isinstance(evidence, dict):
        raise ValueError("proof 的 constraint_evidence 必须是对象")
    constraints: list[str] = []
    declared_source: Any = None
    declared_verified = False
    if isinstance(evidence, dict):
        for field_name in ("known_prefixes", "known_plaintexts"):
            values = evidence.get(field_name)
            if values is None:
                continue
            if not isinstance(values, list):
                raise ValueError(
                    f"proof 的 constraint_evidence.{field_name} 必须是列表"
                )
            for item in values:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(
                        f"proof 的 constraint_evidence.{field_name} 必须是字符串列表"
                    )
                constraints.append(item)
        declared_source = evidence.get("crib_source")
        if declared_source is not None and declared_source not in CRIB_SOURCES:
            raise ValueError(
                f"proof 的 crib_source 无效: {declared_source!r}"
            )
        declared_verified = evidence.get("verified") is True
        if evidence.get("constraints_supplied") is True and not constraints:
            raise ValueError(
                "proof 的 constraints_supplied 为真但未提供非空 "
                "known_prefixes/known_plaintexts"
            )

    if constraints:
        candidate_lower = candidate.lower()
        for constraint in constraints:
            if not candidate_lower.startswith(constraint.lower()):
                raise ValueError(
                    f"proof 的已知约束与 candidate 不一致: {constraint!r}"
                )
        compact_prompt = _compact(prompt or "").lower()
        prompt_grounded = all(
            _compact(constraint).lower() in compact_prompt
            for constraint in constraints
        )
        if declared_source == "prompt" and not prompt_grounded:
            raise ValueError(
                "proof 标注 crib_source=prompt，但已知前缀/明文约束没有出现在题目中"
            )
        if declared_verified and not prompt_grounded:
            raise ValueError(
                "proof 声明 verified=True，但已知前缀/明文约束没有出现在题目中；"
                "flag 形状或解题者自设的假设不能当作题面约束"
            )
    return kind, candidate


def _proof_strength(
    prompt: str,
    proof: dict[str, Any],
    kind: str,
    candidate: str,
) -> tuple[bool, str]:
    """Decide whether replay-valid evidence is hard or only heuristic.

    Hard proofs are one of:
      * a prompt crib that covers the candidate or leaves a semantically
        meaningful residual (a short flag prefix alone proves nothing about
        the rest of the candidate);
      * a pure mechanical encoding chain;
      * RSA exponentiation relation checked by the gate;
      * independent bidirectional replay + non-trivial parameters + semantic
        quality measured with the gate's own word list.

    ``heuristic_only`` from the model is deliberately ignored here: the gate
    assigns strength from independent checks, not from a self-reported flag.
    """
    evidence = proof.get("constraint_evidence")
    constraints: list[str] = []
    if isinstance(evidence, dict):
        for field_name in ("known_prefixes", "known_plaintexts"):
            values = evidence.get(field_name)
            if isinstance(values, list):
                constraints.extend(
                    item for item in values if isinstance(item, str) and item.strip()
                )
    if constraints:
        compact_prompt = _compact(prompt or "").lower()
        prompt_grounded = all(
            _compact(constraint).lower() in compact_prompt
            for constraint in constraints
        )
        if prompt_grounded:
            # Constraints are prefixes of the candidate (checked by
            # _verify_proof).  A short prompt crib such as "flag{" only
            # establishes the prefix; the unexplained remainder must still be
            # meaningful independent evidence.  An exact full candidate crib
            # needs no residual quality check.
            matching = [
                constraint
                for constraint in constraints
                if candidate.lower().startswith(constraint.lower())
            ]
            if matching:
                longest = max(matching, key=len)
                residual = candidate[len(longest):]
                if not residual.strip():
                    return True, "prompt_crib"
                residual_ok, _ratio, _letters = _semantic_quality(residual)
                if residual_ok:
                    return True, "prompt_crib"
                # Do not return a hard verdict here: continue with the
                # kind-specific replay and whole-candidate semantic checks.

    if kind == "encoding_chain":
        layers = proof.get("layers")
        if isinstance(layers, list) and layers:
            normalized = [
                operation.strip().lower()
                for operation in layers
                if isinstance(operation, str)
            ]
            if len(normalized) == len(layers) and all(
                operation in _MECHANICAL_ENCODING_LAYERS
                for operation in normalized
            ):
                return True, "mechanical_replay"
        return False, "ambiguous_encoding_chain"

    if kind == "rsa":
        return True, "rsa_math"

    if kind == "hill":
        try:
            quality_mode = _verify_hill_proof(prompt, proof, candidate)
        except ValueError as exc:
            return False, f"hill_not_verified({exc})"
        return True, f"strong_hill_{quality_mode}"

    if not _printable_text(candidate):
        return False, "not_printable"
    quality_ok, ratio, total_letters = _semantic_quality(candidate)
    if not quality_ok:
        return False, f"semantic_quality({ratio:.2f},{total_letters})"

    ciphertext = str(proof.get("ciphertext") or "")
    if kind == "caesar":
        try:
            shift = int(proof.get("shift"))
        except (TypeError, ValueError):
            return False, "bad_parameters"
        if shift % 26 == 0 or _rot(candidate, shift) != ciphertext:
            return False, "nontrivial_caesar"
        return True, "strong_caesar"
    if kind == "atbash":
        if _atbash(candidate) != ciphertext:
            return False, "atbash_roundtrip"
        return True, "strong_atbash"
    if kind == "substitution":
        mapping = proof.get("mapping")
        if not isinstance(mapping, dict):
            return False, "bad_parameters"
        normalized_mapping: dict[str, str] = {}
        for key, value in mapping.items():
            if not isinstance(key, str) or not isinstance(value, str):
                return False, "bad_parameters"
            key_upper = key.upper()
            value_upper = value.upper()
            if len(key_upper) != 1 or len(value_upper) != 1:
                return False, "bad_parameters"
            normalized_mapping[key_upper] = value_upper
        used = {
            char.upper()
            for char in ciphertext
            if char.isalpha() and char.isascii()
        }
        if not used or not any(
            normalized_mapping.get(char, char) != char for char in used
        ):
            return False, "identity_substitution"
        inverse = {value: key for key, value in normalized_mapping.items()}
        try:
            roundtrip = _decode_substitution(candidate, inverse)
        except ValueError:
            return False, "substitution_roundtrip"
        if roundtrip != ciphertext:
            return False, "substitution_roundtrip"
        return True, "strong_substitution"
    if kind == "vigenere":
        key = proof.get("key")
        if not isinstance(key, str):
            return False, "bad_parameters"
        key_letters = [
            char.lower()
            for char in key
            if char.isalpha() and char.isascii()
        ]
        cipher_letters = sum(
            1 for char in ciphertext if char.isalpha() and char.isascii()
        )
        if not key_letters or all(char == "a" for char in key_letters):
            return False, "nontrivial_vigenere"
        if len(key_letters) > max(2, cipher_letters // 2):
            return False, "vigenere_key_too_long"
        try:
            roundtrip = _vigenere_encrypt(candidate, key)
        except ValueError:
            return False, "vigenere_roundtrip"
        if roundtrip != ciphertext:
            return False, "vigenere_roundtrip"
        return True, "strong_vigenere"
    if kind == "rail_fence":
        try:
            rails = int(proof.get("rails"))
        except (TypeError, ValueError):
            return False, "bad_parameters"
        if rails < 2 or rails >= len(ciphertext):
            return False, "nontrivial_rail_fence"
        if _rail_fence_encode(candidate, rails) != ciphertext:
            return False, "rail_fence_roundtrip"
        return True, "strong_rail_fence"
    if kind == "xor":
        raw_cipher = _hex_bytes(
            proof.get("ciphertext_hex", ciphertext),
            "ciphertext_hex",
        )
        key = _hex_bytes(proof.get("key_hex"), "key_hex")
        if not key or not any(key):
            return False, "empty_xor_key"
        if len(key) > max(2, len(raw_cipher) // 2):
            return False, "xor_key_too_long"
        for encoding in ("utf-8", "latin-1"):
            try:
                candidate_bytes = candidate.encode(encoding)
            except UnicodeEncodeError:
                continue
            roundtrip = bytes(
                byte ^ key[index % len(key)]
                for index, byte in enumerate(candidate_bytes)
            )
            if roundtrip == raw_cipher:
                return True, "strong_xor"
        return False, "xor_roundtrip"
    return False, "heuristic"


def _is_crypto_task(context: VerificationContext) -> bool:
    if context.ledger.skill_loaded("cryptanalysis"):
        return True
    prompt = context.prompt or ""
    lowered = prompt.lower()
    if any(word in lowered for word in _CRYPTO_WORDS):
        return True
    if _proof_payloads(context.ledger):
        return True
    if _flag_prefixes(prompt) and _has_ciphertext_token(prompt):
        return True
    return False


def _strong_solution_request(prompt: str) -> bool:
    text = prompt or ""
    lowered = text.lower()
    explicit_request = any(
        phrase in lowered
        for phrase in (
            "请解密",
            "请破译",
            "请解出",
            "求明文",
            "求出明文",
            "还原密文",
            "还原明文",
            "还原原始明文",
            "还原出明文",
            "分析并还原",
            "解密并",
            "decrypt",
            "decode",
            "crack",
        )
    )
    if not explicit_request and "flag" not in lowered:
        return False
    return bool(
        _flag_prefixes(text)
        or _has_ciphertext_token(text)
        or re.search(r"[A-Za-z0-9+/=_-]{4,}", text)
    )


class CryptoProofVerifier:
    """Require replayable, script-produced proof for crypto flag delivery.

    The verifier is independent of the model's helper implementation: it
    re-applies the claimed transformation itself.  The proof is still a claim
    about the chosen cipher/key; for non-bijective/heuristic methods it does
    not prove that the plaintext is semantically the intended one.
    """

    name = "crypto_proof"

    def applies(self, context: VerificationContext) -> bool:
        return _is_crypto_task(context)

    def verify(self, context: VerificationContext) -> VerifierResult:
        answer = context.answer or ""
        prompt = context.prompt or ""
        proofs = _proof_payloads(context.ledger)
        valid: list[tuple[str, str, dict[str, Any]]] = []
        heuristic: list[tuple[str, str, dict[str, Any]]] = []
        errors: list[str] = []
        for proof in proofs:
            try:
                kind, candidate = _verify_proof(prompt, proof)
                hard, _mode = _proof_strength(prompt, proof, kind, candidate)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if hard:
                valid.append((kind, candidate, proof))
            else:
                heuristic.append((kind, candidate, proof))
        if not proofs and _has_any_proof_attempt(context.ledger):
            errors.append("检测到 crypto_proof 文本但无法解析为合法 JSON")

        if valid:
            if any(
                _answer_adopts_proof(answer, prompt, proof, kind, candidate)
                for kind, candidate, proof in valid
            ):
                return VerifierResult(
                    self.name,
                    "passed",
                    details={
                        "proofs": len(valid),
                        "heuristic_proofs": len(heuristic),
                    },
                )
            if is_partial_answer(answer, context.status):
                return VerifierResult(
                    self.name,
                    "partial",
                    ("已产生 proof 但最终回答未采用或未展示其候选结果",),
                    details={
                        "proofs": len(valid),
                        "heuristic_proofs": len(heuristic),
                    },
                )
            return VerifierResult(
                self.name,
                "blocked",
                (
                    "已产生 crypto_proof，但最终回答既未包含其 candidate 也未说明 "
                    "partial/无法验证；请采用已验证结果或明确标注未验证。",
                ),
                details={
                    "proofs": len(valid),
                    "heuristic_proofs": len(heuristic),
                },
            )

        if heuristic:
            if is_partial_answer(answer, context.status):
                return VerifierResult(
                    self.name,
                    "partial",
                    (
                        "仅有启发式候选 proof；最终回答已明确标注未验证/partial，"
                        "因此保留为候选，不判精确通过。",
                    ),
                    details={"heuristic_proofs": len(heuristic)},
                )
            if any(
                _answer_adopts_proof(answer, prompt, proof, kind, candidate)
                for kind, candidate, proof in heuristic
            ):
                return VerifierResult(
                    self.name,
                    "blocked",
                    (
                        "最终回答包含启发式求解器给出的候选，但没有标注 partial/"
                        "未验证；启发式 proof 只能作为候选，不能当作精确交付。",
                    ),
                    details={"heuristic_proofs": len(heuristic)},
                )
            if _strong_solution_request(prompt):
                return VerifierResult(
                    self.name,
                    "blocked",
                    (
                        "密码题只能产生启发式候选，无法得到确定 proof；"
                        "请明确标注 partial/未验证并说明缺口。",
                    ),
                    details={
                        "heuristic_proofs": len(heuristic),
                        "errors": errors[:5],
                    },
                )

        if is_partial_answer(answer, context.status):
            return VerifierResult(
                self.name,
                "partial",
                ("明确标注未验证/partial，未交付精确结果",),
            )
        if _strong_solution_request(prompt) or errors:
            reason = "密码题没有可重放的 crypto_proof，也未明确标注 partial/未验证"
            if heuristic:
                reason += "（仅有启发式候选）"
            if errors:
                reason += "；proof 校验失败: " + "；".join(errors[:3])
            return VerifierResult(
                self.name,
                "blocked",
                (
                    reason + "。请用 run_python 运行可复现脚本并打印 crypto_proof；"
                    "若确实无法验证，请给出明确的 partial 结论并说明缺口。",
                ),
                details={"errors": errors[:5]},
            )
        return VerifierResult(self.name, "passed")


def _has_any_proof_attempt(ledger: EvidenceLedger) -> bool:
    for record in ledger.records:
        if record.tool == "run_python" and record.ok and "crypto_proof" in record.result:
            return True
    return False


__all__ = ["CryptoProofVerifier"]
