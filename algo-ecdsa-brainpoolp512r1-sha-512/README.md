# algo-ecdsa-brainpoolp512r1-sha-512

Family: SIGNATURE. Files dated 24 September 2026; each json file has its OpenTimestamps proof beside it (`.ots`).

The ground-truth file holds one output computed by Python for the input `test message for ground truth` (input as above; ECDSA, RSA and Ed448 keys were generated at random in that run and not saved, so the stored signature cannot be rechecked from the folder; Ed25519 uses the seed ab repeated 32 times and the folder stores its public key; output from Python cryptography.)

`vectors/standard` holds no test vectors.

The JavaScript and Rust entries in the ground-truth file name a library; no JavaScript or Rust output was computed.

`vectors/hostile` holds 1 file: `hostile_vectors.json` 19 entries. These entries give an input and an expected-behavior label; 0 of 19 entries carry an `expected_output_hex`.

The generator is `generator/generate_ground_truths_v2.py` at the root of this repository.
