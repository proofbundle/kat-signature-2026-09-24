# algo-MuSig2-Ed25519

Family: SIGNATURE. Files dated 24 September 2026; each json file has its OpenTimestamps proof beside it (`.ots`).

The ground-truth file holds `NOT_IMPLEMENTED` for Python: no output was computed for this algorithm.

`vectors/standard/test_vectors.json` holds 10 vectors; 3 of them have every hex field made of one repeated byte value.

The JavaScript and Rust entries in the ground-truth file name a library; no JavaScript or Rust output was computed.

`vectors/hostile` holds 6 files: `boundary_conditions.json` 10 entries; `known_attacks.json` 8 entries; `malformed_input.json` 10 entries; `protocol_violations.json` 6 entries; `resource_exhaustion.json` 6 entries; `state_manipulation.json` 5 entries. These entries give an input and an expected-behavior label; 0 of 45 entries carry an `expected_output_hex`.

The generator is `generator/generate_ground_truths_v2.py` at the root of this repository.
