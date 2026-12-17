// Selective disclosure: prove one file belongs to a signed set without revealing the others.
// Leaf_i = SHA-256(0x00 || salt_i || sha256(file) || sha3-384(file) || blake3(file) || utf8(path))   (RFC 6962 leaf prefix)
// Node   = SHA-256(0x01 || left || right); split at the largest power of two below n (RFC 6962 §2.1).
// The root is signed with the PB-HYBRID-SIG-1 composite (Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128f) over
//   "pb-hybrid-sig-1|ed25519+ml-dsa-65+slh-dsa-sha2-128f|merkle-root|" || tree_size (8 bytes BE) || root.
// A 32-byte random salt per leaf keeps undisclosed siblings from being confirmed by guessing their contents.
//   seal  <pb> <MANIFEST.tsv> <salts-out.json> <root-out.json> <root-sig-out>   (signer side; salts stay with the holder)
//   prove <MANIFEST.tsv> <salts.json> <path> <proof-out.json>                   (holder side)
//   check <pb> <proof.json> <file> <root.json> <root.sig> <ed25519.pub.pem> <pq.public.json>   (anyone)
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import { pathToFileURL } from 'node:url';
const [cmd, ...a] = process.argv.slice(2); const D = path.dirname(new URL(import.meta.url).pathname);
const hex = b => Buffer.from(b).toString('hex'), unhex = s => new Uint8Array(Buffer.from(s, 'hex'));
const cat = (...x) => new Uint8Array(Buffer.concat(x.map(v => Buffer.from(v))));
const LABEL = 'pb-hybrid-sig-1|ed25519+ml-dsa-65+slh-dsa-sha2-128f|merkle-root|';
const lib = async pb => { const i = m => import(pathToFileURL(path.join(pb, m)).href);
  return { H: await i('crypto/hybrids.mjs'), E: await i('crypto/ed25519.mjs'), M: await i('crypto/mldsa.mjs'), S: await i('crypto/slh-dsa.mjs'), sha256: (await i('crypto/sha256.mjs')).sha256 }; };
const rows = f => fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map(l => l.split('\t'));
const leafOf = (sha256, salt, s256, s3, b3, p) => sha256(cat([0], unhex(salt), unhex(s256), unhex(s3), unhex(b3), new TextEncoder().encode(p)));
const k2 = n => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function mth(sha256, L) { if (L.length === 1) return L[0]; const k = k2(L.length); return sha256(cat([1], mth(sha256, L.slice(0, k)), mth(sha256, L.slice(k)))); }
function pathOf(sha256, m, L) { if (L.length === 1) return []; const k = k2(L.length);
  return m < k ? [...pathOf(sha256, m, L.slice(0, k)), hex(mth(sha256, L.slice(k)))] : [...pathOf(sha256, m - k, L.slice(k)), hex(mth(sha256, L.slice(0, k)))]; }
function fold(sha256, m, n, leaf, P) { // RFC 9162 §2.1.3.2
  let fn = m, sn = n - 1, r = leaf; for (const h of P.map(unhex)) { if (sn === 0) return null;
    if ((fn & 1) || fn === sn) { r = sha256(cat([1], h, r)); if (!(fn & 1)) while (fn !== 0 && !(fn & 1)) { fn >>= 1; sn >>= 1; } } else r = sha256(cat([1], r, h));
    fn >>= 1; sn >>= 1; } return sn === 0 ? r : null; }
const rootMsg = (n, root) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return cat(new TextEncoder().encode(LABEL), b, root); };
function parts(X, edpk, pub, sec, seed) { return [
  { name: 'Ed25519', sign: m => X.E.sign(m, seed), verify: (s, m) => X.E.verify(s, m, edpk) },
  { name: 'ML-DSA-65', sign: m => X.M.mldsaSign(unhex(sec.mldsa65_sk), m, new Uint8Array(crypto.randomBytes(32)), 'ML-DSA-65'), verify: (s, m) => X.M.mldsaVerify(unhex(pub.mldsa65_pk), m, s, 'ML-DSA-65') },
  { name: 'SLH-DSA-SHA2-128f', sign: m => X.S.signFips(m, unhex(sec.slh128f_sk), { deterministic: false }), verify: (s, m) => X.S.verifyFips(s, m, unhex(pub.slh128f_pk)) } ]; }
const edRaw = pem => new Uint8Array(crypto.createPublicKey(pem).export({ format: 'der', type: 'spki' }).subarray(-32));
if (cmd === 'seal') {
  const [pb, man, saltsOut, rootOut, sigOut] = a; const X = await lib(pb); const R = rows(man);
  const salts = Object.fromEntries(R.map(r => [r[3], hex(crypto.randomBytes(32))]));
  const L = R.map(r => leafOf(X.sha256, salts[r[3]], ...r)); const root = mth(X.sha256, L);
  const der = crypto.createPrivateKey(fs.readFileSync(path.join(D, 'key-ed25519.pem'))).export({ format: 'der', type: 'pkcs8' });
  const seed = new Uint8Array(der.subarray(der.length - 32));
  const pub = JSON.parse(fs.readFileSync(path.join(D, 'key-pq.public.json'))), sec = JSON.parse(fs.readFileSync(path.join(D, 'key-pq.secret.json')));
  const pp = parts(X, edRaw(fs.readFileSync(path.join(D, 'key-ed25519.pub.pem'))), pub, sec, seed);
  const sig = X.H.sigSign(pp, rootMsg(L.length, root));
  fs.writeFileSync(saltsOut, JSON.stringify(salts, null, 1)); fs.writeFileSync(sigOut, Buffer.from(sig));
  fs.writeFileSync(rootOut, JSON.stringify({ scheme: 'rfc6962-sha256, salted leaves: 0x00||salt||sha256||sha3-384||blake3||path; rows in manifest order', label: LABEL, tree_size: L.length, root: hex(root), signature: path.basename(sigOut) }, null, 1));
  console.log(`sealed ${L.length} leaves root ${hex(root)} composite ${sig.length} bytes verify ${X.H.sigVerify(pp, rootMsg(L.length, root), sig)}`);
} else if (cmd === 'prove') {
  const [man, saltsF, p, out] = a; const R = rows(man), salts = JSON.parse(fs.readFileSync(saltsF)); const { sha256 } = await import(pathToFileURL(path.join(process.env.PB, 'crypto/sha256.mjs')).href);
  const m = R.findIndex(r => r[3] === p); if (m < 0) { console.error('no such path'); process.exit(1); }
  const L = R.map(r => leafOf(sha256, salts[r[3]], ...r));
  fs.writeFileSync(out, JSON.stringify({ path: p, index: m, tree_size: L.length, salt: salts[p], audit_path: pathOf(sha256, m, L) }, null, 1));
  console.log(`proof for ${p}: index ${m} of ${L.length}, ${pathOf(sha256, m, L).length} sibling hashes`);
} else if (cmd === 'check') {
  const [pb, proofF, file, rootF, sigF, edPem, pqF] = a; const X = await lib(pb);
  const pr = JSON.parse(fs.readFileSync(proofF)), rt = JSON.parse(fs.readFileSync(rootF)); const b = fs.readFileSync(file);
  const s256 = crypto.createHash('sha256').update(b).digest('hex'), s3 = crypto.createHash('sha3-384').update(b).digest('hex'), b3 = hex(X.H && (await import(pathToFileURL(path.join(pb, 'crypto/blake3.mjs')).href)).blake3(new Uint8Array(b)));
  const r = fold(X.sha256, pr.index, pr.tree_size, leafOf(X.sha256, pr.salt, s256, s3, b3, pr.path), pr.audit_path);
  const inTree = r !== null && pr.tree_size === rt.tree_size && hex(r) === rt.root;
  const pp = parts(X, edRaw(fs.readFileSync(edPem)), JSON.parse(fs.readFileSync(pqF)));
  const sigOk = X.H.sigVerify(pp, rootMsg(rt.tree_size, unhex(rt.root)), new Uint8Array(fs.readFileSync(sigF)));
  console.log(`${pr.path}: inclusion ${inTree ? 'valid' : 'INVALID'} (index ${pr.index} of ${pr.tree_size}, ${pr.audit_path.length} hashes); root signature ${sigOk ? 'valid' : 'INVALID'}`);
  process.exit(inTree && sigOk ? 0 : 1);
}
