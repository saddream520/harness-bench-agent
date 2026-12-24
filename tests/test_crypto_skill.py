from __future__ import annotations

import base64
import importlib.util
import unittest
from pathlib import Path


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
        )
        self.assertTrue(verified["verified"])
        forged = kit.verify_candidate(
            ciphertext,
            "FRET{MIRROR_SX}",
            ["hex", "reverse"],
        )
        self.assertFalse(forged["chain_matches"])
        self.assertFalse(forged["verified"])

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


if __name__ == "__main__":
    unittest.main()
