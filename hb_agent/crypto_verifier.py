from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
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


def _flag_prefixes(text: str) -> list[str]:
    return [match.group(0) for match in _FLAG_RE.finditer(text or "")]


def _contains_ciphertext(prompt: str, ciphertext: str) -> bool:
    if not ciphertext:
        return False
    if ciphertext in prompt:
        return True
    return _compact(ciphertext) in _compact(prompt)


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


def _verify_proof(prompt: str, proof: dict[str, Any]) -> tuple[str, str]:
    kind = str(proof.get("kind") or "").strip()
    ciphertext = proof.get("ciphertext")
    candidate = proof.get("candidate")
    if not isinstance(ciphertext, str) or not ciphertext:
        raise ValueError("proof 缺少 ciphertext")
    if not isinstance(candidate, str) or not candidate:
        raise ValueError("proof 缺少 candidate")
    if not _contains_ciphertext(prompt, ciphertext):
        raise ValueError("proof 的 ciphertext 未出现在题目中")
    if kind == "encoding_chain":
        layers = proof.get("layers")
        if not isinstance(layers, list) or not layers:
            raise ValueError("encoding_chain proof 缺少 layers")
        current = ciphertext
        for operation in layers:
            decoded = _decode_layer(current, str(operation))
            if decoded is None:
                raise ValueError(f"encoding_chain 的层 {operation!r} 无法重放")
            current = decoded
        if current != candidate:
            raise ValueError("encoding_chain 重放结果与 candidate 不一致")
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
    else:
        raise ValueError(f"不支持的 crypto proof kind: {kind!r}")

    evidence = proof.get("constraint_evidence")
    if not isinstance(evidence, dict) or evidence.get("verified") is not True:
        raise ValueError("proof 缺少通过校验的显式已知前缀/明文约束证据")
    prefixes = evidence.get("known_prefixes")
    plaintexts = evidence.get("known_plaintexts")
    constraints: list[str] = []
    for values in (prefixes, plaintexts):
        if isinstance(values, list):
            constraints.extend(
                str(item)
                for item in values
                if isinstance(item, str) and item.strip()
            )
    if not constraints:
        raise ValueError("proof 的 known_prefixes/known_plaintexts 为空，无法证明答案正确")
    candidate_lower = candidate.lower()
    for constraint in constraints:
        if not candidate_lower.startswith(constraint.lower()):
            raise ValueError(
                f"proof 的已知约束与 candidate 不一致: {constraint!r}"
            )
    compact_prompt = _COMPACT_RE.sub("", (prompt or "").lower())
    if not any(
        _COMPACT_RE.sub("", constraint.lower()) in compact_prompt
        for constraint in constraints
    ):
        raise ValueError(
            "proof 的已知前缀/明文约束没有出现在题目中；"
            "flag 形状或解题者自设的假设不能当作题面约束"
        )
    return kind, candidate


def _is_crypto_task(context: VerificationContext) -> bool:
    if context.ledger.skill_loaded("cryptanalysis"):
        return True
    prompt = context.prompt or ""
    lowered = prompt.lower()
    if any(word in lowered for word in _CRYPTO_WORDS):
        return True
    if _proof_payloads(context.ledger):
        return True
    if _flag_prefixes(context.answer or "") and _has_ciphertext_token(prompt):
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
        flags = _flag_prefixes(answer)
        proofs = _proof_payloads(context.ledger)
        valid: list[tuple[str, str]] = []
        heuristic: list[tuple[str, str]] = []
        errors: list[str] = []
        for proof in proofs:
            try:
                verified = _verify_proof(context.prompt or "", proof)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if proof.get("heuristic_only") is True:
                heuristic.append(verified)
            else:
                valid.append(verified)
        if not proofs and _has_any_proof_attempt(context.ledger):
            errors.append("检测到 crypto_proof 文本但无法解析为合法 JSON")

        if flags:
            candidates = [candidate for _, candidate in valid]
            missing = [
                flag for flag in flags
                if not any(flag in candidate for candidate in candidates)
            ]
            if not missing:
                return VerifierResult(
                    self.name,
                    "passed",
                    details={"proofs": len(valid), "heuristic_proofs": len(heuristic)},
                )
            if is_partial_answer(answer):
                all_candidates = [
                    candidate for _, candidate in valid + heuristic
                ]
                if all(
                    any(flag in candidate for candidate in all_candidates)
                    for flag in flags
                ):
                    return VerifierResult(
                        self.name,
                        "partial",
                        (
                            "回答明确标注 partial，且 flag 只得到启发式候选支持；"
                            "启发式 proof 只能作为未验证候选，不能当作精确答案。",
                        ),
                        details={
                            "proofs": len(valid),
                            "heuristic_proofs": len(heuristic),
                        },
                    )
            reason = (
                "回答中的 flag 缺少可独立重放的 crypto_proof: "
                + ", ".join(missing[:3])
            )
            if heuristic:
                reason += "（存在启发式 proof，但它不能单独证明精确结果）"
            if errors:
                reason += "；proof 校验失败: " + "；".join(errors[:3])
            return VerifierResult(
                self.name,
                "blocked",
                (
                    reason + "。请调用 run_python 使用 crypto_kit 的 proof helper "
                    "生成并打印含 crypto_proof 的 JSON；不要只凭心算交付 flag。"
                    "若无法得到证明，请删除未验证 flag 并明确回答 partial/未验证。",
                ),
                details={
                    "missing": len(missing),
                    "errors": errors[:5],
                    "heuristic_proofs": len(heuristic),
                },
            )

        if valid:
            if any(candidate in answer for _, candidate in valid):
                return VerifierResult(
                    self.name,
                    "passed",
                    details={
                        "proofs": len(valid),
                        "heuristic_proofs": len(heuristic),
                    },
                )
            if is_partial_answer(answer):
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
            if is_partial_answer(answer):
                return VerifierResult(
                    self.name,
                    "partial",
                    (
                        "仅有启发式候选 proof；最终回答已明确标注未验证/partial，"
                        "因此保留为候选，不判精确通过。",
                    ),
                    details={"heuristic_proofs": len(heuristic)},
                )
            if any(candidate in answer for _, candidate in heuristic):
                return VerifierResult(
                    self.name,
                    "blocked",
                    (
                        "最终回答包含启发式求解器给出的候选，但没有标注 partial/"
                        "未验证；启发式 proof 只能作为候选，不能当作精确交付。",
                    ),
                    details={"heuristic_proofs": len(heuristic)},
                )
            if _strong_solution_request(context.prompt or ""):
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

        if is_partial_answer(answer):
            return VerifierResult(
                self.name,
                "partial",
                ("明确标注未验证/partial，未交付精确结果",),
            )
        if _strong_solution_request(context.prompt or "") or errors:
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
