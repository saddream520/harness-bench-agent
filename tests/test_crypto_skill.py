from __future__ import annotations

import base64
import importlib.util
import json
import string
import unittest
from pathlib import Path

from hb_agent.verification import CompletionGate, EvidenceLedger, VerificationContext


KIT_PATH = (
    Path(__file__).resolve().parents[1]
    / "hb_agent"
    / "skills_data"
    / "cryptanalysis"
    / "scripts"
    / "crypto_kit.py"
)


def load_crypto_kit():
    spec = importlib.util.spec_from_file_location("hb_crypto_kit_test", KIT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load crypto_kit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CryptoKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.kit = load_crypto_kit()

    def test_classical_cipher_roundtrips(self) -> None:
        kit = self.kit
        self.assertEqual(kit.rot("Hello, World!", 3), "Khoor, Zruog!")
        self.assertEqual(kit.atbash(kit.atbash("Hello, World!")), "Hello, World!")
        ciphertext = kit.vigenere("Attack at dawn!", "LEMON", decode=False)
        self.assertEqual(ciphertext, "Lxfopv ef rnhr!")
        self.assertEqual(
            kit.vigenere(ciphertext, "LEMON", decode=True),
            "Attack at dawn!",
        )
        encoded = kit.rail_fence_encode("WEAREDISCOVEREDFLEEATONCE", 3)
        self.assertEqual(
            kit.rail_fence_decode(encoded, 3),
            "WEAREDISCOVEREDFLEEATONCE",
        )
        self.assertEqual(kit.morse_decode(kit.morse_encode("SOS HELP")), "sos help")
        english = (
            "The quick brown fox jumps over the lazy dog. "
            "This is a simple English sentence for ranking."
        )
        self.assertGreater(kit.score_text(english), kit.score_text("xzqvbnmplkjhgf"))

    def test_encoding_candidates_cover_common_layers(self) -> None:
        kit = self.kit
        for encoded, expected in (
            ("aGVsbG8=", "hello"),
            ("68656c6c6f", "hello"),
            ("hello%20world", "hello world"),
        ):
            with self.subTest(encoded=encoded):
                texts = [item["text"] for item in kit.decode_candidates(encoded)]
                self.assertIn(expected, texts)

    def test_extract_clues_records_explicit_evidence(self) -> None:
        kit = self.kit
        prompt = (
            "请处理 hex 编码，共 2 层，已知格式 FLAG{，"
            "key is LEMON，已知明文前缀是 HELLO"
        )
        ciphertext = "7D58535F4B525841494D494F7B54455246"
        clues = kit.extract_clues(prompt, ciphertext)
        self.assertEqual(clues["explicit_encodings"], ["hex"])
        self.assertEqual(clues["layer_count_hint"], 2)
        self.assertEqual(clues["known_prefixes"], ["FLAG{"])
        self.assertEqual(clues["known_plaintexts"], ["HELLO"])
        self.assertEqual(clues["key_clues"], ["LEMON"])
        self.assertTrue(clues["fingerprints"]["hex"]["decodes"])
        self.assertIn("hex", clues["likely_encodings"])

    def test_fingerprints_cover_encoding_layers(self) -> None:
        kit = self.kit
        self.assertTrue(kit.fingerprint_text("68656c6c6f")["hex"]["decodes"])
        self.assertTrue(kit.fingerprint_text("aGVsbG8=")["base64"]["decodes"])
        self.assertTrue(kit.fingerprint_text("NBSWY3DP")["base32"]["decodes"])
        self.assertTrue(kit.fingerprint_text("hello%20world")["url"]["decodes"])
        self.assertTrue(
            kit.fingerprint_text(kit.morse_encode("HELLO"))["morse"]["decodes"]
        )
        reversed_result = kit.fingerprint_text("}XS_KRXAIMIO{TERF")
        self.assertTrue(reversed_result["reverse"]["flag_like"])
        self.assertIn("reverse", reversed_result["likely_encodings"])

    def test_recursive_decode_uses_prefix_and_verifies_chain(self) -> None:
        kit = self.kit
        plaintext = "FLAG{NESTED_BASE64_TEST}"
        encoded = base64.b64encode(plaintext.encode()).decode()
        for _ in range(2):
            encoded = base64.b64encode(encoded.encode()).decode()
        candidates = kit.recursive_decode(
            encoded, max_depth=4, top=5, known_prefixes="FLAG{"
        )
        self.assertEqual(candidates[0]["text"], plaintext)
        self.assertEqual(candidates[0]["chain"], ["base64", "base64", "base64"])
        self.assertTrue(candidates[0]["known_prefix_match"])
        verdict = kit.verify_candidate(
            encoded,
            plaintext,
            candidates[0]["chain"],
            known_prefixes="FLAG{",
            prompt=f"已知 flag 前缀 FLAG{{，密文 {encoded}，请解码。",
        )
        self.assertTrue(verdict["chain_matches"])
        self.assertTrue(verdict["verified"])

    def test_verification_rejects_an_unapplied_guess(self) -> None:
        kit = self.kit
        ciphertext = "7D58535F4B525841494D494F7B54455246"
        candidate = kit.recursive_decode(
            ciphertext, top=3, known_prefixes="FRET{"
        )[0]
        self.assertEqual(candidate["text"], "FRET{OIMIAXRK_SX}")
        self.assertEqual(candidate["chain"], ["hex", "reverse"])
        verified = kit.verify_candidate(
            ciphertext,
            candidate["text"],
            candidate["chain"],
            known_prefixes="FRET{",
            prompt=f"已知 flag 前缀 FRET{{，密文 {ciphertext}，请解码。",
        )
        self.assertTrue(verified["verified"])
        forged = kit.verify_candidate(
            ciphertext,
            "FRET{MIRROR_SX}",
            ["hex", "reverse"],
            prompt=f"已知 flag 前缀 FRET{{，密文 {ciphertext}，请解码。",
        )
        self.assertFalse(forged["chain_matches"])
        self.assertFalse(forged["verified"])

    def test_7d_cipher_requires_a_constraint_bound_proof_after_regression(self) -> None:
        kit = self.kit
        ciphertext = "7D58535F4B525841494D494F7B54455246"
        prompt = (
            f"密文 {ciphertext}，flag 格式为 FRET{{...}}，"
            "请解密得到 flag。"
        )
        for answer in ("FRET{MIRROR_SX}", "FRET{LRNRZCIP_HC}"):
            report = CompletionGate().check(
                prompt=prompt,
                answer=answer,
                outputs=(),
                ledger=EvidenceLedger(),
            )
            self.assertTrue(
                any(result.status == "blocked" for result in report.results),
                (answer, report),
            )

        proof = kit.verify_candidate(
            ciphertext,
            "FRET{OIMIAXRK_SX}",
            ["hex", "reverse"],
            known_prefixes="FRET{",
            prompt=prompt,
        )
        self.assertTrue(proof["crypto_proof"]["constraint_evidence"]["verified"])
        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="call_py",
            tool="run_python",
            arguments={},
            result="exit_code=0\n[stdout]\n" + json.dumps(proof, ensure_ascii=False),
            ok=True,
        )
        report = CompletionGate().check(
            prompt=prompt,
            answer="FRET{OIMIAXRK_SX}",
            outputs=(),
            ledger=ledger,
        )
        # A format prefix plus hex/reverse can replay the bytes, but no
        # independent semantic evidence supports the long gibberish payload.
        # It must remain a heuristic candidate rather than an exact answer.
        self.assertFalse(report.passed, report)
        self.assertTrue(
            any(result.status == "blocked" for result in report.results),
            report,
        )
        self.assertIn("启发式", report.failure_text)

    def test_pure_encoding_chain_is_mechanical_replay(self) -> None:
        kit = self.kit
        plaintext = "FLAG{NO_CONSTRAINT_BUT_VALID_CHAIN}"
        encoded = base64.b64encode(plaintext.encode()).decode()
        verdict = kit.verify_candidate(encoded, plaintext, ["base64"])
        self.assertTrue(verdict["chain_matches"])
        self.assertTrue(verdict["mechanical_replay"])
        self.assertFalse(verdict["verified"])
        proof = verdict["crypto_proof"]
        self.assertEqual(proof["kind"], "encoding_chain")
        self.assertTrue(proof["mechanical_replay"])
        self.assertFalse(proof["constraint_evidence"]["verified"])

        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="call_py",
            tool="run_python",
            arguments={},
            result="exit_code=0\n[stdout]\n" + json.dumps(verdict, ensure_ascii=False),
            ok=True,
        )
        report = CompletionGate().check(
            prompt=f"请解码这个 Base64 字符串：{encoded}",
            answer=plaintext,
            outputs=(),
            ledger=ledger,
        )
        self.assertTrue(report.passed, report)

    def test_ambiguous_chain_still_requires_explicit_constraints(self) -> None:
        kit = self.kit
        plaintext = "FLAG{AMBIGUOUS_REVERSE}"
        ciphertext = plaintext[::-1]
        verdict = kit.verify_candidate(ciphertext, plaintext, ["reverse"])
        self.assertTrue(verdict["chain_matches"])
        self.assertFalse(verdict["mechanical_replay"])
        self.assertFalse(verdict["verified"])
        proof = verdict["crypto_proof"]
        self.assertTrue(proof["heuristic_only"])
        self.assertFalse(proof["mechanical_replay"])
        self.assertEqual(proof["constraint_evidence"]["crib_source"], "none")
        self.assertIn("未提供题面约束", verdict["reason"])

    def test_helper_and_runtime_share_the_proof_contract(self) -> None:
        from hb_agent.crypto_verifier import (
            CRYPTO_PROOF_SCHEMA_VERSION,
            SUPPORTED_PROOF_KINDS,
        )

        schema = self.kit.runtime_proof_schema()
        self.assertEqual(schema["schema_version"], CRYPTO_PROOF_SCHEMA_VERSION)
        self.assertEqual(
            tuple(schema["supported_proof_kinds"]),
            SUPPORTED_PROOF_KINDS,
        )
        self.assertEqual(
            set(schema["analysis_only"]),
            set(),
        )
        self.assertTrue({"xor", "rsa"} <= set(schema["supported_proof_kinds"]))
        self.assertEqual(
            tuple(schema["mechanical_encoding_layers"]),
            tuple(sorted(self.kit.MECHANICAL_ENCODING_LAYERS)),
        )

    def test_proof_helpers_expose_constraints_and_heuristic_marker(self) -> None:
        kit = self.kit
        verified = kit.proof_caesar(
            "KHOOR ZRUOG",
            3,
            known_prefixes="HELLO",
            prompt="已知明文前缀 HELLO，密文 KHOOR ZRUOG，请解密。",
        )
        self.assertTrue(verified["verified"])
        proof = verified["crypto_proof"]
        self.assertEqual(proof["kind"], "caesar")
        self.assertEqual(proof["shift"], 3)
        self.assertFalse(proof["heuristic_only"])
        self.assertTrue(proof["constraint_evidence"]["verified"])
        unconstrained = kit.proof_caesar("KHOOR ZRUOG", 3)
        self.assertFalse(unconstrained["verified"])
        self.assertTrue(unconstrained["heuristic_only"])
        self.assertTrue(unconstrained["crypto_proof"]["heuristic_only"])
        self.assertFalse(
            unconstrained["crypto_proof"]["constraint_evidence"]["verified"]
        )
        heuristic = kit.proof_caesar(
            "KHOOR ZRUOG",
            3,
            known_prefixes="HELLO",
            heuristic_only=True,
            prompt="已知明文前缀 HELLO，密文 KHOOR ZRUOG，请解密。",
        )
        self.assertTrue(heuristic["verified"])
        self.assertTrue(heuristic["crypto_proof"]["heuristic_only"])

        guessed = kit.proof_caesar(
            "KHOOR ZRUOG",
            3,
            known_prefixes="HELLO",
        )
        self.assertFalse(guessed["verified"])
        self.assertTrue(guessed["crypto_proof"]["heuristic_only"])
        self.assertEqual(
            guessed["crypto_proof"]["constraint_evidence"]["crib_source"],
            "guess",
        )

    def test_xor_and_rsa_proof_helpers_are_runtime_verifiable(self) -> None:
        kit = self.kit
        plaintext = "HELLO WORLD"
        raw = plaintext.encode("utf-8")
        key = bytes([0x42])
        ciphertext = kit.xor_bytes(raw, key)
        xor = kit.proof_xor(ciphertext.hex(), key.hex())
        self.assertEqual(xor["crypto_proof"]["kind"], "xor")
        self.assertEqual(
            xor["crypto_proof"]["schema_version"],
            kit.CRYPTO_PROOF_SCHEMA_VERSION,
        )
        xor_ledger = EvidenceLedger()
        xor_ledger.record(
            step=1,
            call_id="call_xor",
            tool="run_python",
            arguments={},
            result="exit_code=0\n[stdout]\n" + json.dumps(xor, ensure_ascii=False),
            ok=True,
        )
        xor_report = CompletionGate().check(
            prompt=f"密文 {ciphertext.hex()}，请解码。",
            answer=plaintext,
            outputs=(),
            ledger=xor_ledger,
        )
        self.assertTrue(xor_report.passed, xor_report)

        p, q, e = 1009, 1013, 65537
        modulus = p * q
        message = int.from_bytes(b"OK", "big")
        c = pow(message, e, modulus)
        rsa = kit.proof_rsa(c, e, modulus, message, p=p, q=q)
        self.assertEqual(rsa["crypto_proof"]["kind"], "rsa")
        self.assertEqual(
            rsa["crypto_proof"]["schema_version"],
            kit.CRYPTO_PROOF_SCHEMA_VERSION,
        )
        rsa_ledger = EvidenceLedger()
        rsa_ledger.record(
            step=1,
            call_id="call_rsa",
            tool="run_python",
            arguments={},
            result="exit_code=0\n[stdout]\n" + json.dumps(rsa, ensure_ascii=False),
            ok=True,
        )
        rsa_report = CompletionGate().check(
            prompt=f"RSA 密文 {c}，e={e}，n={modulus}，请解密。",
            answer="OK",
            outputs=(),
            ledger=rsa_ledger,
        )
        self.assertTrue(rsa_report.passed, rsa_report)

    def test_classify_cipher_and_heuristic_limits(self) -> None:
        kit = self.kit
        plaintext = (
            "the quick brown fox jumps over the lazy dog and then runs "
            "through the green forest because every good agent must "
            "solve the problem with reliable evidence and careful "
            "analysis while keeping the final answer short and clear "
            "for the user"
        )
        classified = kit.classify_cipher(kit.rot(plaintext, 3))
        candidates = {
            item["cipher"]: item for item in classified["candidates"]
        }
        self.assertIn("caesar", candidates)
        self.assertEqual(candidates["caesar"]["proof_shift"], 3)
        self.assertIn("substitution", candidates)
        self.assertTrue(any(
            "启发式" in note or "假设" in note
            for note in classified["notes"]
        ))
        guide = kit.heuristic_guide("substitution_solver")
        self.assertEqual(guide["method"], "substitution_solver")
        self.assertIn("150", guide["applicable_length"])
        self.assertIn("英语", guide["languages"])
        self.assertIn("不能作为精确", guide["false_positive_risks"])
        all_guides = kit.heuristic_guide()
        self.assertIn("frequency", all_guides["methods"])
        self.assertIn("general_warning", all_guides)

    def test_substitution_solver_marks_heuristic_candidate(self) -> None:
        kit = self.kit
        plaintext = (
            "the quick brown fox jumps over the lazy dog and then runs "
            "through the green forest because every good agent must "
            "solve the problem with reliable evidence and careful "
            "analysis while keeping the final answer short and clear "
            "for the user"
        )
        mapping = dict(
            zip(string.ascii_lowercase, "qwertyuiopasdfghjklzxcvbnm")
        )
        ciphertext = "".join(mapping.get(char, char) for char in plaintext)
        solver = kit.solve_substitution(
            ciphertext,
            iterations=6000,
            restarts=8,
            top=1,
            seed=0,
        )
        self.assertEqual(solver["method"], "substitution_solver")
        self.assertTrue(solver["heuristic_only"])
        self.assertEqual(solver["status"], "candidate_only")
        winner = solver["candidates"][0]
        self.assertEqual(winner["candidate"], plaintext)
        self.assertTrue(winner["heuristic_only"])
        self.assertTrue(winner["crypto_proof"]["heuristic_only"])
        self.assertTrue(winner["crypto_proof"]["mapping"])

    def test_recursive_decode_respects_bounds(self) -> None:
        kit = self.kit
        encoded = base64.b64encode(b"FLAG{BOUNDED}").decode()
        for _ in range(3):
            encoded = base64.b64encode(encoded.encode()).decode()
        limited_depth = kit.recursive_decode(
            encoded, max_depth=1, top=100
        )
        self.assertTrue(all(item["depth"] <= 1 for item in limited_depth))
        limited_states = kit.recursive_decode(
            encoded, max_depth=6, top=100, max_states=3
        )
        self.assertLessEqual(len(limited_states), 3)

    def test_known_prefix_attacks_rank_verified_candidates(self) -> None:
        kit = self.kit
        shifted = kit.known_prefix_shift("KHOOR ZRUOG", "HELLO")
        self.assertEqual(shifted[0]["shift"], 3)
        self.assertEqual(shifted[0]["text"], "HELLO WORLD")
        self.assertTrue(shifted[0]["verified"])
        vigenere = kit.known_plaintext_candidates(
            "LXFOPVEFRNHR", "ATTACKATDAWN"
        )
        self.assertEqual(vigenere[0]["method"], "vigenere")
        self.assertEqual(vigenere[0]["key"], "lemon")
        self.assertEqual(vigenere[0]["text"], "ATTACKATDAWN")
        self.assertTrue(vigenere[0]["verified"])

    def test_morse_tolerant_keeps_flag_tokens(self) -> None:
        kit = self.kit
        self.assertEqual(
            kit.morse_decode_tolerant("... --- ... / { _ }"),
            "sos {_}",
        )

    def test_hash_candidates_are_recognized(self) -> None:
        kit = self.kit
        self.assertIn("sha256", kit.identify_hash("a" * 64))
        self.assertIn("bcrypt", kit.identify_hash("$2b$12$" + "a" * 53))
        self.assertEqual(kit.identify_hash("not-a-hash"), [])

    def test_xor_helpers(self) -> None:
        kit = self.kit
        plaintext = "Hello world, this is an English sentence for xor."
        raw = plaintext.encode("utf-8")
        key = bytes([0x42])
        ciphertext = kit.xor_bytes(raw, key)
        self.assertEqual(kit.xor_bytes(ciphertext, key), raw)
        candidates = kit.xor_single_byte(ciphertext, top=256)
        self.assertTrue(
            any(
                item["key"] == 0x42 and item["text"] == plaintext
                for item in candidates
            )
        )
        repeating = kit.repeating_key_xor(
            kit.xor_bytes((plaintext * 3).encode("utf-8"), b"KEY"),
            max_key_length=5,
            top=8,
        )
        self.assertTrue(any(item["key"] == "KEY" for item in repeating))

    def test_number_theory_and_rsa(self) -> None:
        kit = self.kit
        self.assertEqual(kit.extended_gcd(30, 18)[0], 6)
        self.assertEqual(kit.modinv(17, 3120), 2753)
        self.assertTrue(kit.is_probable_prime(1_000_003))
        self.assertFalse(kit.is_probable_prime(1_000_001))
        self.assertEqual(kit.integer_nth_root(27, 3), 3)
        self.assertEqual(kit.integer_nth_root(31, 3), 3)
        factors, remainder = kit.factor_trial(360)
        self.assertEqual(factors, [2, 2, 2, 3, 3])
        self.assertEqual(remainder, 5)
        self.assertEqual(kit.fermat_factor(1009 * 1013), (1009, 1013))
        self.assertEqual(kit.rsa_small_e(42**3, 3, 3233), 42)
        self.assertEqual(kit.rsa_wiener(17993, 90581), (239, 379))
        modulus = 61 * 53
        message = 42
        self.assertEqual(
            kit.rsa_common_modulus(
                pow(message, 7, modulus),
                7,
                pow(message, 17, modulus),
                17,
                modulus,
            ),
            message,
        )
        decrypted = kit.rsa_from_factors(
            pow(message, 17, modulus),
            17,
            61,
            53,
        )
        self.assertEqual(decrypted["m"], message)

    def test_classification_solver_proof_passes_completion_gate(self) -> None:
        kit = self.kit
        plaintext = "HELLO WORLD THIS IS A LONG ENOUGH CAESAR SAMPLE"
        ciphertext = kit.rot(plaintext, 3)
        prompt = f"已知明文前缀 HELLO，密文 {ciphertext}，请解密。"

        classified = kit.classify_cipher(ciphertext)
        caesar = next(
            item
            for item in classified["candidates"]
            if item["cipher"] == "caesar"
        )
        self.assertEqual(caesar["proof_shift"], 3)

        solved = kit.known_prefix_shift(ciphertext, "HELLO")
        self.assertTrue(solved[0]["verified"])
        proof = kit.proof_caesar(
            ciphertext,
            int(solved[0]["shift"]),
            known_prefixes=["HELLO"],
            prompt=prompt,
        )
        self.assertTrue(proof["crypto_proof"]["constraint_evidence"]["verified"])

        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="call_py",
            tool="run_python",
            arguments={"code": "print(json.dumps(proof))"},
            result="exit_code=0\n[stdout]\n" + json.dumps(proof, ensure_ascii=False),
            ok=True,
        )
        context = VerificationContext(
            prompt=prompt,
            answer=plaintext,
            outputs=(),
            ledger=ledger,
        )
        report = CompletionGate().check(
            prompt=context.prompt,
            answer=context.answer,
            outputs=(),
            ledger=ledger,
        )
        self.assertTrue(report.passed, report)
        self.assertIn("crypto_proof", [item.verifier for item in report.results])

    def test_gate_rejects_wrong_candidates_even_with_well_formed_proof(self) -> None:
        kit = self.kit
        plaintext = "HELLO WORLD THIS IS A LONG ENOUGH CAESAR SAMPLE"
        ciphertext = kit.rot(plaintext, 3)
        prompt = f"已知明文前缀 HELLO，密文 {ciphertext}，请解密。"
        proof = kit.proof_caesar(
            ciphertext,
            3,
            known_prefixes=["HELLO"],
            prompt=prompt,
        )

        def report_for(answer: str, candidate_proof: dict[str, object]):
            ledger = EvidenceLedger()
            ledger.record(
                step=1,
                call_id="call_py",
                tool="run_python",
                arguments={},
                result="exit_code=0\n[stdout]\n"
                + json.dumps(candidate_proof, ensure_ascii=False),
                ok=True,
            )
            return CompletionGate().check(
                prompt=prompt,
                answer=answer,
                outputs=(),
                ledger=ledger,
            )

        wrong_answer = report_for(plaintext[:-1] + "X", proof)
        self.assertTrue(wrong_answer.passed is False, wrong_answer)
        self.assertTrue(
            any(item.status == "blocked" for item in wrong_answer.results),
            wrong_answer,
        )

        wrong_proof = kit.proof_caesar(
            ciphertext,
            4,
            known_prefixes=["HELLO"],
            prompt=prompt,
        )
        wrong_candidate = kit.rot(ciphertext, -4)
        wrong_shift = report_for(wrong_candidate, wrong_proof)
        self.assertTrue(
            any(item.status == "blocked" for item in wrong_shift.results),
            wrong_shift,
        )

    def test_short_substitution_solver_failure_stays_heuristic(self) -> None:
        kit = self.kit
        plaintext = "attacks at dawn"
        key = "qwertyuiopasdfghjklzxcvbnm"
        encrypt = {
            source: target
            for source, target in zip(string.ascii_lowercase, key)
        }
        ciphertext = "".join(
            encrypt.get(char.lower(), char) for char in plaintext
        )
        result = kit.solve_substitution(ciphertext, seed=0)
        self.assertEqual(result["status"], "candidate_only")
        self.assertTrue(result["heuristic_only"])
        self.assertTrue(result["candidates"])
        self.assertTrue(
            all(item["candidate"].lower() != plaintext for item in result["candidates"])
        )
        self.assertTrue(
            all(
                item["heuristic_only"]
                and item["crypto_proof"]["heuristic_only"]
                for item in result["candidates"]
            )
        )
        self.assertTrue(
            any("单表替换求解通常不可靠" in item for item in result["warnings"])
        )


if __name__ == "__main__":
    unittest.main()
