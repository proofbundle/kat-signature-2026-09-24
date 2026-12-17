# Signatures over MANIFEST.tsv

`MANIFEST.tsv` lists SHA-256, SHA3-384 and BLAKE3 for every file in this repository. It is signed three ways by the signer whose public keys are in this directory:

Ed25519 (RFC 8032): `MANIFEST.tsv.ed25519.sig`, key `signer-ed25519.pub.pem`.
ML-DSA-65 (FIPS 204): `MANIFEST.tsv.mldsa65.sig`, key `mldsa65_pk` in `signer-pq.public.json`.
SLH-DSA-SHA2-128f (FIPS 205): `MANIFEST.tsv.slhdsa128f.sig`, key `slh128f_pk` in `signer-pq.public.json`.

Ed25519 check:

```
openssl pkeyutl -verify -rawin -pubin -inkey signatures/signer-ed25519.pub.pem -in MANIFEST.tsv -sigfile signatures/MANIFEST.tsv.ed25519.sig
```

Signed 2026-12-17 by Claude (claude-opus-5-5) for ProofBundle. Ed25519 public key SHA-256 (DER SPKI) `3e9a9bb4a27ce79710bdb9c27f66645e48c5ef5d88b3d75cb14796a5a00fd938`.

## Reproduce everything

```
git clone https://github.com/proofbundle/proofbundle ../proofbundle
node signatures/verify.mjs ../proofbundle
```

`verify.mjs` re-hashes every file in `MANIFEST.tsv` (SHA-256 and SHA3-384 with Node's built-in crypto, BLAKE3 with `crypto/blake3.mjs`), checks the Ed25519 signature with Node's built-in crypto, and checks the ML-DSA-65 and SLH-DSA-SHA2-128f signatures with `crypto/mldsa.mjs` and `crypto/slh-dsa.mjs` from the public proofbundle repository. Exit status 0 when every file and all three signatures check.

The ML-DSA-65 signature also verifies under an independent implementation, `dilithium-py` (`ML_DSA_65.verify`).

## composite signature and per-file proofs

`manifest.tsv.hybrid.sig` is one composite signature (proofbundle `crypto/hybrids.mjs`) over `pb-hybrid-sig-1|ed25519+ml-dsa-65+slh-dsa-sha2-128f|` followed by the bytes of `MANIFEST.tsv`. all three components must verify; none verifies alone against the bare manifest, so no component can be stripped out and presented by itself. `verify.mjs` checks it.

`merkle-root.json` is an rfc 6962 sha-256 merkle root over one salted leaf per file: `0x00 || salt || sha256 || sha3-384 || blake3 || path`. `merkle-root.hybrid.sig` is the same composite over `pb-hybrid-sig-1|ed25519+ml-dsa-65+slh-dsa-sha2-128f|merkle-root|` followed by the tree size (8 bytes, big-endian) and the root. a single file is proven with its salt and its audit path alone, and the other files stay undisclosed. the salts are in `merkle-salts.json` here because every file in this repository is already public; for a private set the holder keeps the salts and hands out one proof at a time.

```
PB=../proofbundle node signatures/merkle-disclose.mjs prove MANIFEST.tsv signatures/merkle-salts.json <path> proof.json
node signatures/merkle-disclose.mjs check ../proofbundle proof.json <path> signatures/merkle-root.json signatures/merkle-root.hybrid.sig signatures/signer-ed25519.pub.pem signatures/signer-pq.public.json
```
