# Cryptanalysis workflow

Use this skill for authorized CTF challenges, defensive analysis, and cryptography puzzles. Work from the exact ciphertext or encoded input; do not guess a flag or plaintext without computational verification.

## First steps

1. Record the **exact** input, including case, whitespace, punctuation, and whether it is hex, base64, or raw bytes.
2. Decide whether it is an encoding layer, a hash, classical encryption, XOR, or public-key cryptography. If unsure, test encodings first.
3. Call `load_skill` with `name="cryptanalysis"` to see the full resource list. The bundled helper is `scripts/crypto_kit.py`; its root directory is returned in the `root` field.
4. Use `run_python` to load and call the helper. Example:

```python
import importlib.util, json
path = r"<root>/scripts/crypto_kit.py"
spec = importlib.util.spec_from_file_location("crypto_kit", path)
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)
print(json.dumps(kit.caesar_bruteforce("KHOOR ZRUOG")[:3], ensure_ascii=False))
```

5. Record the intermediate bytes/string and the exact operation that produced each layer. Verify the final plaintext by a flag format, checksum, known plaintext, or a re-encryption that reproduces the input.

## Encoding and layered encodings

- `decode_candidates(text)` tries base64, base64url, base32, base85, hex, and URL decoding where applicable and returns candidates with a rough score.
- Scores are only for ranking. Confirm by readable structure, expected flag format, or recursion.
- For multiple layers, decode one layer at a time and keep the raw output; do not drop leading zeros or uppercase hex.
- `identify_hash(value)` reports candidate hash families from length/prefix; it is not a cracker. If a hash must be inverted, check whether a local wordlist or known-plaintext source is provided. Never claim a preimage without evidence.

## Classical ciphers

- Caesar/ROT: `rot(text, n)`, `caesar_bruteforce(text)`.
- Atbash: `atbash(text)`.
- Vigenere: `vigenere(text, key, decode=True)` and `vigenere_break(text)` for frequency-based candidates.
- Rail fence: `rail_fence_encode(text, rails)` / `rail_fence_decode(text, rails)`.
- Morse: `morse_encode(plain)` / `morse_decode(code)`.
- `frequency(text)` and `index_of_coincidence(text)` help distinguish substitution/transposition and pick key lengths.
- For Vigenere, also consider known plaintext/crib when frequency analysis is weak for short texts.

## XOR

- Work with bytes: `bytes.fromhex(...)` or base64 decoding, not accidentally re-encoded Unicode text.
- `xor_bytes(data, key)` XORs two byte strings.
- `xor_single_byte(data)` returns ranked single-byte XOR candidates (`key`, `text`, `score`).
- `repeating_key_xor(data, max_key_length=40)` returns ranked candidate keys and decrypted text. Small samples can be ambiguous; check common words, flag format, or known bytes.

## RSA and number-theory helpers

- `factor_trial(n, limit=200000)` returns `(factors, remainder)`; verify `is_probable_prime(remainder)` and `product(factors) * remainder == n`.
- `fermat_factor(n)` helps when p and q are close; `rsa_wiener(e, n)` handles unusually large `e`/small `d`.
- `rsa_small_e(c, e, n, max_k=0)` checks exact integer roots of `c + k*n`.
- `rsa_common_modulus(c1, e1, c2, e2, n)` combines two ciphertexts under the same modulus when `gcd(e1, e2) == 1`.
- `rsa_from_factors(c, e, p, q)` computes d, decrypts, verifies, and returns `n`, `phi`, `d`, `m`, `m_hex`, and best-effort `text`.
- `extended_gcd`, `modinv`, `long_to_bytes`/`bytes_to_long`, `integer_nth_root`, `is_probable_prime` are available for custom attacks.

## Modern primitives

- If the task involves AES/DES/ChaCha20/elliptic curves, first check whether a trusted installed library is available (`cryptography`, `Crypto`, etc.) or whether the problem is actually about a mode misuse that can be solved mathematically.
- For AES-CTR/CBC nonce or IV reuse, compare keystreams or bit-flipping behavior analytically before attempting implementation. Do not install random packages from the network.
- If the task requires a primitive this environment does not provide, report the missing capability clearly and provide any recoverable parameters or mathematical analysis.

## Final answer checklist

- State the recovered plaintext or answer first, then list the algorithm/key/parameters and the verification step.
- If multiple candidates remain, show the strongest candidate and why it is preferred; mention remaining ambiguity only when it is real.
- Do not present a candidate as verified if it has not been checked.
