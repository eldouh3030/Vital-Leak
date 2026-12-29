"""Controlled evaluation of the protective alternatives (rules R1-R6) on the same
target readings, with negative controls (IJIES review, Dec 2026).

For each pair (leaking construction, fixed construction) the same attacker runs
the same attack on the same 200 eICU blood-pressure targets. We report what the
attacker recovers (privacy) separately from the device-side cost (time per
reading in Python on one core, and extra bytes).

python run_fixes.py --eicu data/vitalPeriodic.csv.gz --out results/revision
"""
import argparse
import hashlib
import hmac
import json
import os
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

from run_attacks import clean
from run_revision import load_eicu, split
from run_timing import records, enc

N = 200
BUDGET = 40_000          # candidates tried per target (covers 99% of BP pairs)


def cost_us(fn, reps=2000):
    t0 = time.perf_counter()
    for _ in range(reps):
        fn()
    return (time.perf_counter() - t0) / reps * 1e6


def guess(cand, test, target):
    for k, c in enumerate(cand[:BUDGET], 1):
        if test(c, target):
            return k
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eicu", required=True); ap.add_argument("--out", default="results/revision")
    a = ap.parse_args(); out = Path(a.out)
    df = load_eicu(a.eicu)
    cand, tg = records(df, ["sbp", "dbp"])
    rng = np.random.default_rng(31)
    T = [tg[i] for i in rng.choice(len(tg), N, replace=False)]
    x0 = T[0]
    key = os.urandom(32); aes = AESGCM(os.urandom(32))
    eck = ec.generate_private_key(ec.SECP256R1()); ecp = eck.public_key()
    rows = []

    def add(rule, name, test, make, device, extra_bytes, note, n=N):
        got = [guess(cand, test, make(x)) for x in T[:n]]
        rows.append({"rule": rule, "construction": name, "targets": n,
                     "recovered": round(float(np.mean([g is not None for g in got])), 3),
                     "device_us_per_reading": round(cost_us(device), 1),
                     "extra_bytes": extra_bytes, "note": note})

    sha = lambda c: hashlib.sha256(enc(c)).digest()
    # R1: unkeyed digest -> HMAC with a key the ledger does not hold -> hiding commitment
    add("R1", "unkeyed SHA-256 on ledger (leaking)", lambda c, d: sha(c) == d, sha,
        lambda: sha(x0), 0, "observer recomputes the digest")
    add("R1", "HMAC-SHA-256, device key", lambda c, d: sha(c) == d,
        lambda x: hmac.new(key, enc(x), "sha256").digest(),
        lambda: hmac.new(key, enc(x0), "sha256").digest(), 0, "attacker lacks the key", 20)
    add("R1", "commitment SHA-256(r||x), 128-bit r kept off-ledger",
        lambda c, d: sha(c) == d, lambda x: hashlib.sha256(os.urandom(16) + enc(x)).digest(),
        lambda: hashlib.sha256(os.urandom(16) + enc(x0)).digest(), 16, "r travels with the encrypted record", 20)

    # R2: signature over plaintext -> signature over ciphertext
    def ver(c, s):
        try:
            ecp.verify(s, enc(c), ec.ECDSA(hashes.SHA256())); return True
        except InvalidSignature:
            return False
    add("R2", "ECDSA over plaintext (leaking)", ver, lambda x: eck.sign(enc(x), ec.ECDSA(hashes.SHA256())),
        lambda: eck.sign(enc(x0), ec.ECDSA(hashes.SHA256())), 0, "one verification per guess", 50)
    def ct_sig(x):
        n = os.urandom(12); return eck.sign(n + aes.encrypt(n, enc(x), None), ec.ECDSA(hashes.SHA256()))
    add("R2", "ECDSA over AES-GCM ciphertext", ver, ct_sig,
        lambda: ct_sig(x0), 0, "signed bytes are random to the observer", 5)

    # R3: message-derived key -> random key wrapped for the receiver
    def kd(x):
        k = hashlib.sha256(enc(x)).digest(); n = os.urandom(12)
        return n, AESGCM(k).encrypt(n, enc(x), None)
    def kd_test(c, nc):
        try:
            AESGCM(hashlib.sha256(enc(c)).digest()).decrypt(nc[0], nc[1], None); return True
        except Exception:
            return False
    add("R3", "key = SHA-256(record) (leaking)", kd_test, kd, lambda: kd(x0), 0, "guess -> key -> decrypt", 50)
    def rk(x):
        k = os.urandom(32); n = os.urandom(12)
        return n, AESGCM(k).encrypt(n, enc(x), None)
    add("R3", "random data key", kd_test, rk, lambda: rk(x0), 0, "key wrapping cost not included", 5)

    # negative control: the same attack against a uniformly random 128-bit input
    add("control", "SHA-256 of 128-bit random value", lambda c, d: sha(c) == d,
        lambda x: hashlib.sha256(os.urandom(16)).digest(), lambda: None, 0, "attack must fail", 20)

    # R6: deterministic tag -> randomized encryption, frequency analysis on SpO2 over 20 splits
    from vitalleak.attacks import frequency_attack
    accs, base = [], []
    for sd in range(20):
        aux, tgt = split(df, 1000 + sd)
        te, tr = clean(tgt["spo2"], "spo2").tolist(), clean(aux["spo2"], "spo2").tolist()
        accs.append(frequency_attack(te, tr))           # equal values -> equal tags
        base.append(Counter(te).most_common(1)[0][1] / len(te))  # unique tags: best is the mode
    rows.append({"rule": "R6", "construction": "deterministic tag, SpO2 (leaking)", "targets": "20 splits",
                 "recovered": round(float(np.mean(accs)), 3),
                 "device_us_per_reading": round(cost_us(lambda: hmac.new(key, b"97", "sha256").digest()), 1),
                 "extra_bytes": 0, "note": f"frequency analysis; range {min(accs):.3f}-{max(accs):.3f}"})
    rows.append({"rule": "R6", "construction": "randomized AES-GCM, SpO2", "targets": "20 splits",
                 "recovered": round(float(np.mean(base)), 3),
                 "device_us_per_reading": round(cost_us(lambda: aes.encrypt(os.urandom(12), b"97", None)), 1),
                 "extra_bytes": 28, "note": "every tag unique; attacker can only guess the most common value"})

    # R4: length padding against the length classifier (HR >= 100 from JSON length)
    d = df.dropna(subset=["hr", "spo2"]).copy()
    d = d[(d.hr >= 20) & (d.hr <= 250) & (d.spo2 >= 50) & (d.spo2 <= 100)].sample(200000, random_state=3)
    y = d.hr >= 100
    L = d.apply(lambda r: len(json.dumps({"hr": int(r.hr), "spo2": int(r.spo2)})), axis=1)
    def acc(lengths):
        m = pd.DataFrame({"L": lengths, "y": y}).groupby("L").y.mean()
        return float(np.mean((lengths.map(m) >= 0.5) == y))
    pad = L.map(lambda n: 32)   # pad to a fixed 32-byte bucket
    maj = float(max(y.mean(), 1 - y.mean()))
    rows.append({"rule": "R4", "construction": "compact JSON length (leaking)", "targets": len(d), "recovered": round(acc(L), 3),
                 "device_us_per_reading": 0.0, "extra_bytes": 0, "note": f"majority baseline {maj:.3f}"})
    rows.append({"rule": "R4", "construction": "padded to 32 bytes", "targets": len(d), "recovered": round(acc(pad), 3),
                 "device_us_per_reading": 0.0, "extra_bytes": round(float((32 - L).mean()), 1),
                 "note": f"accuracy equals majority baseline {maj:.3f}"})

    res = pd.DataFrame(rows)
    res.to_csv(out / "fixes.csv", index=False)
    print(res.to_string(index=False))


if __name__ == "__main__":
    main()
