# Cryptanalysis workflow

Use this skill for authorized CTF challenges, defensive analysis, and cryptography puzzles. Work from the exact ciphertext or encoded input; do not guess a flag or plaintext without computational verification.

## Mandatory workflow

1. Call `load_skill` for `cryptanalysis` to get the resource `root`. Load `scripts/crypto_kit.py` with `run_python` and keep the exact ciphertext unchanged.
2. **Record the clue checklist before solving.** Pass both the task text and the exact ciphertext to `kit.extract_clues(prompt, ciphertext)` and print its JSON. The recorded checklist must name, when present:
   - explicit encoding names and `likely_encodings` from the Python fingerprints;
   - layer-count hints from the task text;
   - known flag prefix / known plaintext (`FLAG{`, `FRET{`, a given crib, etc.);
   - key, keyword, shift, or other key clues.
3. **Run the Python fingerprints and classify first:** `hex`, `base64`, `base64url`, `base32`, `url`, `morse`, `reverse` (including its score gain), printable ratio, and flag-like text. Then call `kit.fingerprint_text(text)` and `kit.classify_cipher(text)` and print their JSON. Read `kit.heuristic_guide()` and choose hypotheses from the returned candidates. Fingerprints and classifications are evidence for the next step, never proof of the plaintext.
4. **Prefer known-prefix work to brute force.** When a known prefix/crib exists, call `kit.known_plaintext_candidates(text, known_prefix)` (Caesar shifts plus Vigenère column constraints completed by text score); use `kit.known_prefix_shift` or `kit.vigenere_known_prefix` for one method. Only use unrestricted brute force after the clue-driven options fail.
5. **Decode layers with a bound.** `kit.recursive_decode(text, max_depth=..., top=..., known_prefixes=...)` explores shape-eligible layers (hex, base64/base64url, base32, url, tolerant Morse, reverse), deduplicates states, and returns each candidate's `chain`, `depth`, `flag_like`, `known_prefix_match`, and heuristic `score`. Keep the default small bounds; do not write an unbounded loop over arbitrary transforms.
6. **Use the solver for monoalphabetic substitution when the evidence supports it.** Call `kit.solve_substitution(text, known_prefixes=..., known_plaintexts=..., top=...)` only after the cipher family and language are plausible; its bundled English wordlist and quadgram search return candidates with `heuristic_only=True`. Treat every candidate as a hypothesis until a proof is replayed with explicit constraints. Short texts or non-English text can produce confident-looking nonsense.
7. **Generate and print a proof before answering.** For an encoding chain use `kit.verify_candidate(original, candidate, chain, known_prefixes=..., known_plaintexts=...)`; for the other supported families use the matching `kit.proof_*` helper (for example `proof_caesar`, `proof_substitution`, `proof_atbash`, `proof_vigenere`, `proof_rail_fence`, `proof_encoding_chain`). Print the returned JSON envelope with `run_python`. A proof is usable only when `verified=True`, its `constraint_evidence` was actually supplied by the question, and `heuristic_only` is false. A high score, flag-shaped text, or a solver's ranked candidate is not verification.
8. **Respect the finish gate.** The runtime replays proof envelopes from successful `run_python` output and checks their constraints. If it rejects the final answer, use the rejection to supply a valid proof with explicit task constraints, or clearly report a partial result and the missing verification. Keep time budget last: check `load_skill`'s time metadata before expensive searches.

```python
import importlib.util, json
path = r"<root>/scripts/crypto_kit.py"
spec = importlib.util.spec_from_file_location("crypto_kit", path)
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)

prompt = "<task text>"
text = "<exact ciphertext>"
print(json.dumps(kit.extract_clues(prompt, text), ensure_ascii=False, indent=2))
print(json.dumps(kit.classify_cipher(text), ensure_ascii=False, indent=2))
candidates = kit.recursive_decode(text, max_depth=4, top=10, known_prefixes=kit.extract_clues(prompt, text)["known_prefixes"])
print(json.dumps(candidates[:5], ensure_ascii=False, indent=2))
print(json.dumps(kit.heuristic_guide(), ensure_ascii=False, indent=2))
```

## Encoding fingerprints and layered encodings

- **Hex:** an even-length `[0-9a-fA-F]+` string; decode with `bytes.fromhex`, preserving raw intermediate bytes. A hex string can also look base64-shaped, so trust the `decodes` evidence.
- **Base64 / base64url:** check alphabet and padding; preserve `+` `/` `=` (or `-` `_`). Binary intermediate bytes are not plaintext.
- **Base32:** uppercase A-Z2-7 with optional `=` padding; A-Z-only words are usually not valid base32 evidence unless decoded text is also readable.
- **URL:** percent-decoding can be a layer; only `%XX`-bearing input is eligible.
- **Morse:** dots, dashes, separators `/`, `|`, or whitespace. `morse_decode` is canonical; `morse_decode_tolerant` preserves literal `{`, `}`, and `_` tokens inside a flag-like wrapper.
- **Reverse:** always test the shape and score of the reversed string; a reverse alone is meaningful only with a format/known-plaintext constraint.
- `decode_candidates(text, top=24)` is the old single-layer candidate helper. It does not feed decoded output back into another layer; use `recursive_decode` for layered work.
- Keep every intermediate string and its exact operation. Do not drop leading zeros or uppercase hex. When an intermediate result is unreadable, return to the prompt's explicit clues and re-run `extract_clues`; do not add endless speculative transforms.
- `identify_hash(value)` reports candidate hash families from length/prefix; it is not a cracker. Never claim a preimage without evidence.
- If the input is genuinely binary or requires a primitive not provided by this environment, state the boundary instead of forcing ASCII text.

## Proof helpers and finish-time verification

- Every `proof_*` helper takes the exact original ciphertext and returns an envelope with `verified`, `candidate`, `constraint_evidence`, and `crypto_proof`. The supported proof kinds are `encoding_chain`, `substitution`, `caesar`, `atbash`, `vigenere`, and `rail_fence`.
- Always pass the actual constraints from the question as `known_prefixes` or `known_plaintexts`. A proof whose constraint does not come from the question, or whose candidate does not satisfy the supplied constraint, is rejected by the runtime gate.
- `heuristic_only=True` is appropriate for ranked guesses from frequency analysis, Vigenere key search, substitution search, or rail-fence scoring. Such a proof may support only a clearly marked partial/candidate answer; never present it as an exact flag or plaintext.
- `proof_encoding_chain` is for layered hex/base64/base32/url/Morse/reverse decoding; for classical keys use the matching family helper. Print each proof envelope as JSON from `run_python` with exit code 0 so the runtime can inspect it.

## Known-prefix and known-plaintext work

- `known_prefix_shift(text, known_prefix)`: derives Caesar shifts from the known prefix, scores consistency, and returns `verified=True` only when the candidate starts with the prefix and re-encryption reproduces the input.
- `vigenere_known_prefix(text, known_prefix, max_key_length=20)`: uses the known prefix to constrain key columns and completes unexplored positions by per-column text score. It is bounded by `max_key_length`; check `reencrypts` and `verified`.
- `known_plaintext_candidates(text, known_plaintext, max_key_length=20, top=10)`: combines those methods, ranks, and de-duplicates candidates. Pass the actual known prefix; do not treat an assumed flag format as known plaintext without saying so.
- After a prefix attack, report the recovered key and the exact chain/parameters. If several candidates remain, list the strongest verified one and the residual ambiguity.

## Classical ciphers

- Caesar/ROT: `rot(text, n)`, `caesar_bruteforce(text)`, `proof_caesar(text, shift, known_prefixes=...)`.
- Atbash: `atbash(text)`, `proof_atbash(text, known_prefixes=...)`.
- Vigenere: `vigenere(text, key, decode=True)`, `vigenere_break(text)` for frequency-based candidates, and `proof_vigenere(text, key, known_prefixes=...)`.
- Rail fence: `rail_fence_encode(text, rails)` / `rail_fence_decode(text, rails)`; prove a recovered key with `proof_rail_fence(text, rails, known_prefixes=...)`.
- Monoalphabetic substitution: `classify_cipher(text)` to form a hypothesis, then `solve_substitution(text, known_prefixes=..., known_plaintexts=...)`; its candidate is always heuristic-only until independently constrained and replayed.
- Morse: `morse_encode(plain)` / `morse_decode(code)` / `morse_decode_tolerant(code)`.
- `frequency(text)` and `index_of_coincidence(text)` help distinguish substitution/transposition and pick key lengths.
- Do not enumerate full transposition/key spaces without a clue or a tight budget. State the explored bound and whether the result is verified.

## Heuristic applicability and false-positive limits

Call `kit.heuristic_guide()` for the authoritative text; the method also accepts a single method name. The built-in guide currently covers these boundaries:

- `frequency`: English monoalphabetic signals are useful from about 100 letters, weak below 50; other languages and short flag-like strings can mislead, and frequencies never prove plaintext.
- `index_of_coincidence`: suggested for English substitution/transposition-family decisions from about 150 letters; 80-150 is only a hint and below 80 is unreliable. Vigenere periods can accidentally raise it.
- `caesar_bruteforce`: a known prefix/flag shape can identify a shift with as few as 4-8 letters; language scoring alone needs about 60 letters. Always confirm with a prefix or replay proof.
- `known_prefix_shift`: at least about 3 known plaintext letters are safer; shorter cribs can leave multiple shifts consistent, and the crib itself must be correct.
- `vigenere_break` / `vigenere_known_prefix`: English scoring is recommended from 150 letters (300 for more stable keys), with key length capped at 20; short samples overfit and long keys can fit noise. Confirm key columns with a proof.
- `rail_fence`: scoring usually needs about 25 letters; short texts make rails 2-4 hard to distinguish. State the rails bound and verify against a known format or proof.
- `substitution_solver`: English wordlist/quadgram search is recommended from 150 letters, better at 250+, and unreliable below 60; foreign languages, proper nouns, and symbols can produce plausible wrong text. It always returns candidates, not verification.
- `score_text`: only a ranking heuristic; below about 80 English letters its variance is high. It is never a correctness proof.

All of these guides are for English/Latin-letter statistics. They do not replace prompt constraints, replayed proofs, or the runtime finish gate.

## XOR

- Work with bytes: `bytes.fromhex(...)` or base64 decoding, not accidentally re-encoded Unicode text.
- `xor_bytes(data, key)` XORs two byte strings.
- `xor_single_byte(data)` returns ranked single-byte XOR candidates (`key`, `text`, `score`).
- `repeating_key_xor(data, max_key_length=40)` returns ranked candidate keys and decrypted text. Small samples can be ambiguous; check common words, flag format, or known bytes, and verify with `xor_bytes`.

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

- State the recovered plaintext or answer first only when a verified proof and the question's explicit constraints support it. List the exact algorithm chain/key/parameters and the proof result (`verified` and `constraint_evidence`).
- Use the matching `proof_*` helper (or `verify_candidate` for an encoding chain) before claiming verification. A flag-shaped string, a repeated transformation that was never applied, or a frequency score alone is not proof.
- If no candidate satisfies the explicit constraints, say so honestly, show the best fingerprint/candidate plus the gap, and label heuristic output as partial. Do not present an unverified solver candidate as the answer.
- If the runtime finish gate rejects a result, respond to the specific rejection: add a task-grounded proof or clearly report partial progress. Never try to evade the gate by rewording an unverified candidate.
- Do not continue unbounded enumeration. Stop when the explicit clue constraints are exhausted or the remaining budget cannot justify another search branch.
