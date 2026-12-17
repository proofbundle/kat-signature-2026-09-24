// Reproduce this repository's seal.
// usage: git clone https://github.com/proofbundle/proofbundle ../proofbundle
//        node signatures/verify.mjs ../proofbundle
// Checks: every file listed in MANIFEST.tsv against its SHA-256, SHA3-384 and BLAKE3;
// the Ed25519 signature (Node built-in crypto); the ML-DSA-65 and SLH-DSA-SHA2-128f signatures
// (FIPS 204 / FIPS 205 code from the public proofbundle/proofbundle repository).
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import { pathToFileURL } from 'node:url';
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const pb = path.resolve(process.argv[2] || '../proofbundle');
const imp = m => import(pathToFileURL(path.join(pb, m)).href);
const { mldsaVerify } = await imp('crypto/mldsa.mjs');
const { verifyFips } = await imp('crypto/slh-dsa.mjs');
const { blake3 } = await imp('crypto/blake3.mjs');
const H = await imp('crypto/hybrids.mjs'), E = await imp('crypto/ed25519.mjs');
const hex = b => Buffer.from(b).toString('hex'), unhex = s => new Uint8Array(Buffer.from(s, 'hex'));
const man = fs.readFileSync(path.join(root, 'MANIFEST.tsv'));
let bad = 0, n = 0;
for (const line of man.toString().split('\n').filter(Boolean)) {
  const [s256, s3, b3, p] = line.split('\t'); const b = fs.readFileSync(path.join(root, p)); n++;
  if (crypto.createHash('sha256').update(b).digest('hex') !== s256 || crypto.createHash('sha3-384').update(b).digest('hex') !== s3 || hex(blake3(new Uint8Array(b))) !== b3) { bad++; console.log('MISMATCH', p); }
}
const S = f => fs.readFileSync(path.join(root, 'signatures', f));
const ed = crypto.verify(null, man, crypto.createPublicKey(S('signer-ed25519.pub.pem')), S('MANIFEST.tsv.ed25519.sig'));
const pub = JSON.parse(S('signer-pq.public.json'));
const ml = mldsaVerify(unhex(pub.mldsa65_pk), new Uint8Array(man), new Uint8Array(S('MANIFEST.tsv.mldsa65.sig')), 'ML-DSA-65');
const slh = verifyFips(new Uint8Array(S('MANIFEST.tsv.slhdsa128f.sig')), new Uint8Array(man), unhex(pub.slh128f_pk));
// composite: one object, every component must verify, signed over a labeled message so no component stands alone
const label = new TextEncoder().encode('pb-hybrid-sig-1|ed25519+ml-dsa-65+slh-dsa-sha2-128f|');
const edpk = new Uint8Array(crypto.createPublicKey(S('signer-ed25519.pub.pem')).export({ format: 'der', type: 'spki' }).subarray(-32));
const parts = [{ verify: (s, m) => E.verify(s, m, edpk) }, { verify: (s, m) => mldsaVerify(unhex(pub.mldsa65_pk), m, s, 'ML-DSA-65') }, { verify: (s, m) => verifyFips(s, m, unhex(pub.slh128f_pk)) }];
const hy = H.sigVerify(parts, new Uint8Array([...label, ...man]), new Uint8Array(S('manifest.tsv.hybrid.sig')));
console.log(`files ${n}, hash mismatches ${bad}; Ed25519 ${ed ? 'valid' : 'INVALID'}; ML-DSA-65 ${ml ? 'valid' : 'INVALID'}; SLH-DSA-SHA2-128f ${slh ? 'valid' : 'INVALID'}; composite ${hy ? 'valid' : 'INVALID'}`);
process.exit(bad || !ed || !ml || !slh || !hy ? 1 : 0);
