from __future__ import annotations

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
