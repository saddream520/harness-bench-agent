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
6. **Use the solver for monoalphabetic substitution when the evidence supports it.** Call `kit.solve_substitution(text, known_prefixes=..., known_plaintexts=..., top=...)` only after the cipher family and language are plausible; its bundled English wordlist and quadgram search return candidates with `heuristic_only=True`. A solver candidate is still a hypothesis: exact acceptance requires either an explicit task crib or a proof that the runtime can independently replay and validate (see step 7). Short texts or non-English text can produce confident-looking nonsense.
7. **Generate and print a proof before answering.** Pass the exact task text with `prompt=prompt` to the matching helper: `kit.verify_candidate(original, candidate, chain, prompt=prompt, ...)` for encoding chains; `kit.proof_encoding_chain`, `proof_substitution`, `proof_caesar`, `proof_atbash`, `proof_vigenere`, `proof_rail_fence`, `proof_xor`, or `proof_rsa` for the other families. Print the returned JSON envelope with `run_python`. The runtime distinguishes three tiers:
   - **Mechanical replay:** a deterministic encoding chain (`hex`, `base64`, `base64url`, `base32`, `base85`, `url`, `morse`) is accepted when `mechanical_replay=True`, without a crib.
   - **Task-grounded constraint:** pass only cribs actually present in the task text. `constraint_evidence.verified=True` and `crib_source="prompt"` mean the gateway found those constraints in the prompt; a guessed constraint gets `crib_source="guess"` and `verified=False`, never hard verification.
   - **Strong blind verification:** for ambiguous or statistical families, the gateway independently checks bidirectional replay (decrypt, then re-encrypt back to the ciphertext), rejects trivial parameters (for example an over-long Vigenère key or all-zero XOR key), and measures English quality with its own word model. It does not trust a model-provided `heuristic_only` flag or semantic score. XOR and RSA have replayable proofs too; RSA checks `pow(m, e, n) == c` (and optional `p*q=n`).
   Only those tiers allow an exact result. Everything else must use `heuristic_only=True` and `status="partial"`, or clearly report partial progress. A high score, flag-shaped text, or a ranked guess alone is never verification.
8. **Respect the finish gate and declare status.** The runtime replays proof envelopes from successful `run_python` output. In `finish`, use `status="exact"` only for a verified result; use `status="partial"` when withholding exact claims or reporting only an unverified candidate (this takes priority over wording markers). `status` is optional, but explicit status avoids false inference from prose. If the gate rejects the final answer, supply a valid proof or clearly report a partial result and the missing verification. Keep time budget last: check `load_skill`'s time metadata before expensive searches.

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
- **Reverse:** always test the shape and score of the reversed string; a reverse alone is only a hypothesis unless the runtime's strong verification or a known-format constraint confirms the result.
- `decode_candidates(text, top=24)` is the old single-layer candidate helper. It does not feed decoded output back into another layer; use `recursive_decode` for layered work.
- Keep every intermediate string and its exact operation. Do not drop leading zeros or uppercase hex. When an intermediate result is unreadable, return to the prompt's explicit clues and re-run `extract_clues`; do not add endless speculative transforms.
- `identify_hash(value)` reports candidate hash families from length/prefix; it is not a cracker. Never claim a preimage without evidence.
- If the input is genuinely binary or requires a primitive not provided by this environment, state the boundary instead of forcing ASCII text.

## Proof helpers and finish-time verification

- Every `proof_*` helper takes the exact original ciphertext (or ciphertext bytes/integers for XOR/RSA) and returns a schema v3 envelope with `schema_version`, `mechanical_replay`, `verified`, `heuristic_only`, `candidate`, `constraint_evidence`, and `crypto_proof`. The supported runtime proof kinds are `encoding_chain`, `substitution`, `caesar`, `atbash`, `vigenere`, `rail_fence`, `xor`, and `rsa`. Use `kit.runtime_proof_schema()` to print the authoritative schema version, mechanical layer set, supported kinds, and analysis-only methods (currently empty).
- Always pass the actual task text as `prompt=prompt`, and the actual constraints from the question as `known_prefixes`/`known_plaintexts` when you have them. The helper cannot know the question otherwise: constraints it cannot find in `prompt` are recorded as `crib_source="guess"` with `verified=False`. The runtime gate requires prompt-grounded constraints for a *hard* constraint override; purely mechanical encoding chains (`hex`, `base64`, `base64url`, `base32`, `base85`, `url`, `morse`) are accepted on mechanical replay alone. If you do not pass `prompt`, a guessed crib will not be treated as task-grounded.
- `heuristic_only=True` is forced automatically when an ambiguous proof has neither mechanical replay nor a verified task constraint. The runtime may still accept the same proof through its own strong verification (bidirectional replay, nontrivial parameters, independent English quality). Otherwise submit it only as a clearly marked `partial` candidate; never present it as an exact flag or plaintext.
- `proof_encoding_chain` is for layered encoding/decoding. Use `proof_xor(ciphertext_hex, key_hex, prompt=prompt, ...)` for fixed-key XOR and `proof_rsa(ciphertext, e, n, plaintext, p=..., q=..., prompt=prompt, ...)` for RSA. Print each proof envelope as JSON from `run_python` with exit code 0 so the runtime can inspect it.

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
- Monoalphabetic substitution: `classify_cipher(text)` to form a hypothesis, then `solve_substitution(text, known_prefixes=..., known_plaintexts=...)`. The runtime may accept a substitution proof through strong verification only if bidirectional replay and independent English quality both pass; otherwise submit the candidate only as partial.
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
- For fixed-key XOR, produce a replayable proof with `proof_xor(ciphertext_bytes.hex(), key_bytes.hex(), prompt=prompt)` (or pass the original hex strings). The runtime checks the decoded text, bidirectional re-XOR, nonempty/nontrivial key length, and independent printable/English quality. An assumed key or plaintext that cannot be replayed must be reported as partial rather than wrapped in a fake `crypto_proof`.

## RSA and number-theory helpers

- `factor_trial(n, limit=200000)` returns `(factors, remainder)`; verify `is_probable_prime(remainder)` and `product(factors) * remainder == n`.
- `fermat_factor(n)` helps when p and q are close; `rsa_wiener(e, n)` handles unusually large `e`/small `d`.
- `rsa_small_e(c, e, n, max_k=0)` checks exact integer roots of `c + k*n`.
- `rsa_common_modulus(c1, e1, c2, e2, n)` combines two ciphertexts under the same modulus when `gcd(e1, e2) == 1`.
- `rsa_from_factors(c, e, p, q)` computes d, decrypts, verifies, and returns `n`, `phi`, `d`, `m`, `m_hex`, and best-effort `text`.
- `extended_gcd`, `modinv`, `long_to_bytes`/`bytes_to_long`, `integer_nth_root`, `is_probable_prime` are available for custom attacks.
- Produce an RSA proof with `proof_rsa(c, e, n, m, candidate=..., p=..., q=..., prompt=prompt)`. The runtime independently checks `pow(m, e, n) == c` and, when supplied, `p*q == n`; this mathematical replay is strong verification without needing a prompt crib. If the candidate plaintext is not printed by the helper, pass the exact answer text as `candidate=...` so it can be adopted.

## Modern primitives

- If the task involves AES/DES/ChaCha20/elliptic curves, first check whether a trusted installed library is available (`cryptography`, `Crypto`, etc.) or whether the problem is actually about a mode misuse that can be solved mathematically.
- For AES-CTR/CBC nonce or IV reuse, compare keystreams or bit-flipping behavior analytically before attempting implementation. Do not install random packages from the network.
- If the task requires a primitive this environment does not provide, report the missing capability clearly and provide any recoverable parameters or mathematical analysis.

## Final answer checklist

- State the recovered plaintext or answer first only when a runtime-supported proof supports it: a pure deterministic encoding chain with `mechanical_replay=True`, a proof with task-grounded `constraint_evidence.verified=True`, or an objectively replayable strong proof (for example valid XOR/RSA, or bidirectional classical replay whose decoded text passes the runtime's independent English check). List the exact algorithm chain/key/parameters and the proof result (`schema_version`, `mechanical_replay`, `verified`, `heuristic_only`, `crib_source`, and `constraint_evidence`).
- Use the matching `proof_*` helper (or `verify_candidate` for an encoding chain) before claiming verification. A flag-shaped string, a repeated transformation that was never applied, or a frequency score alone is not proof.
- If no candidate satisfies verification, say so honestly, show the best fingerprint/candidate plus the gap, and set `status="partial"` for heuristic output. Do not present an unverified solver candidate as the answer.
- If the runtime finish gate rejects a result, respond to the specific rejection: add a task-grounded proof or clearly report partial progress. Never try to evade the gate by rewording an unverified candidate.
- If the gate rejects a proof, use the specific reason in the tool error; do not merely reword the same unverified candidate. XOR/RSA now have explicit helpers, so use `proof_xor`/`proof_rsa` instead of claiming an unsupported kind.
- Do not continue unbounded enumeration. Stop when the explicit clue constraints are exhausted or the remaining budget cannot justify another search branch.
