# kat-signature

Known-answer folders for 92 signature algorithms, generated on 24 September 2026 by `generator/generate_ground_truths_v2.py` (one machine path in that file is replaced with `<host path>`; the folders and their OpenTimestamps proofs are byte-identical to the originals).

## What is in the folders

36 folders have a Python-computed output in `ground-truths/ground_truth.json`; 56 hold `NOT_IMPLEMENTED`. 6 of the computed outputs can be rechecked from the folder alone. How the computed outputs were produced: input as above; ECDSA, RSA and Ed448 keys were generated at random in that run and not saved, so the stored signature cannot be rechecked from the folder; Ed25519 uses the seed ab repeated 32 times and the folder stores its public key; output from Python cryptography.

The JavaScript and Rust entries in the ground-truth files name a library; no JavaScript or Rust output was computed.

`vectors/standard/test_vectors.json` exists in 9 folders and holds 90 vectors in total; 27 of them have every hex field made of one repeated byte value (for example key `1414...14`, expected output `5a5a...5a`).

`INDEX.tsv` lists every folder with its counts; each folder has `STATUS.json` and `README.md`.

## Verify

`MANIFEST.tsv` lists SHA-256, SHA3-384 and BLAKE3 for every file, and `signatures/` holds the signatures and the commands in `signatures/README.md`.

ProofBundle
