#!/usr/bin/env python3
# recompute the stored python ground-truth outputs with the OpenSSL command line, from the constants the generator uses
# (input `test message for ground truth`; HMAC key 20 x 0x0b; cipher keys and IVs all zero; password `password`,
# salt `saltsaltsaltsalt`; PKCS7-padded input for ciphers). read-only on the source. usage: kat-recheck.py <algo-repos dir> <out.tsv>
import os, sys, json, subprocess
K, OUT = sys.argv[1:3]
T = b'test message for ground truth'
def run(args, inp=None):
    r = subprocess.run(args, input=inp, capture_output=True)
    return r.stdout if r.returncode == 0 and r.stdout else None
def txt(b): return b.decode().strip() if b else None
rows = []
for d in sorted(x for x in os.listdir(K) if os.path.isdir(os.path.join(K, x))):
    g = os.path.join(K, d, 'ground-truths', 'ground_truth.json')
    if not os.path.exists(g): continue
    j = json.load(open(g)); fam = j['family']; out = j['reference_implementations']['python']['output']
    if isinstance(out, dict) or not out or str(out).startswith('NOT_IMPL'): continue
    out = str(out).lower(); n = d[5:]; method = ''; got = None
    if fam == 'DIGEST':
        nb = len(out) // 2
        for nm in (n, n.replace('-', ''), n.replace('-', '_')):
            for alg in (nm, nm.replace('sha3', 'sha3-')):
                a = ['openssl', 'dgst', '-' + alg, '-r'] + (['-xoflen', str(nb)] if alg.startswith('shake') else [])
                o = run(a, T)
                if o: got = txt(o).split()[0]; method = ' '.join(a); break
            if got: break
    elif fam == 'MAC' and n.startswith('hmac-'):
        a = ['openssl', 'mac', '-digest', n[5:], '-macopt', 'hexkey:' + '0b' * 20, 'HMAC']; o = run(a, T); got = txt(o).lower() if o else None; method = ' '.join(a)
    elif fam == 'KDF':
        dg = {'1': 'SHA1', '256': 'SHA256', '384': 'SHA384', '512': 'SHA512'}.get(n.split('-')[-1])
        if n.startswith('pbkdf2-hmac-sha-') and dg:
            a = ['openssl', 'kdf', '-keylen', '32', '-kdfopt', 'digest:' + dg, '-kdfopt', 'pass:password', '-kdfopt', 'salt:saltsaltsaltsalt', '-kdfopt', 'iter:1000', 'PBKDF2']
        elif n.startswith('hkdf-sha-') and dg:
            a = ['openssl', 'kdf', '-keylen', '32', '-kdfopt', 'digest:' + dg, '-kdfopt', 'key:password', '-kdfopt', 'salt:saltsaltsaltsalt', '-kdfopt', 'info:ground truth', 'HKDF']
        elif n == 'scrypt':
            a = ['openssl', 'kdf', '-keylen', '32', '-kdfopt', 'pass:password', '-kdfopt', 'salt:saltsaltsaltsalt', '-kdfopt', 'n:16384', '-kdfopt', 'r:8', '-kdfopt', 'p:1', 'SCRYPT']
        else: a = None
        if a: o = run(a); got = txt(o).replace(':', '').lower() if o else None; method = ' '.join(a)
    elif fam == 'CIPHER':
        p = n.split('-')
        if p[0] == 'aes' and p[2] in ('ecb', 'cbc', 'cfb', 'ofb', 'ctr'): cn = 'aes-%s-%s' % (p[1], p[2]); kb = int(p[1]) // 8; ivb = 16
        elif p[0] in ('3des', 'des') and p[1] in ('ecb', 'cbc', 'cfb', 'ofb'): cn = 'des-ede3-' + p[1]; kb = 24; ivb = 8
        else: cn = None
        if cn:
            bs = 16 if p[0] == 'aes' else 8; pad = bs - len(T) % bs; a = ['openssl', 'enc', '-' + cn, '-nopad', '-K', '00' * kb] + ([] if p[-1] == 'ecb' else ['-iv', '00' * ivb]); o = run(a, T + bytes([pad]) * pad); got = o.hex() if o else None; method = ' '.join(a)
    if got is None: rows.append((d, fam, 'not_rechecked', '', '', '')); continue
    rows.append((d, fam, 'match' if got == out else 'differs', out[:16], got[:16], method))
with open(OUT, 'w') as fh:
    fh.write('folder\tfamily\tresult\tstored_first_8_bytes\trecomputed_first_8_bytes\topenssl_command\n')
    for r in rows: fh.write('\t'.join(r) + '\n')
import collections
print(dict(collections.Counter((r[1], r[2]) for r in rows)))
print('differs:', [r[0] for r in rows if r[2] == 'differs'])
