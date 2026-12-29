"""End-to-end attack timings on the five designs confirmed from the full text,
with repeated runs (IJIES review, Dec 2026).

Each attack enumerates candidates in dictionary order (learned from auxiliary
patients) followed by the rest of the plausible range, and stops at the first
candidate that passes the observer's check. The check is the real operation
the observer would run, not only a hash:

  Xu et al.          SHA-256 of the record on the ledger (C1). The RSA PKCS#1 v1.5
                     signature also reveals that digest to anyone with the public key.
  Bhuvaneshwari      SHA-256 of a class label (five classes).
  Gowthamani         ECDSA P-256 signature over SHA-256(M) next to the ciphertext (C2):
                     one signature verification per guess (stand-in curve).
  Khadidos           key = SHA-256(record); AES-256-GCM ciphertext visible (C3):
                     one key derivation and one authenticated decryption per guess
                     (AES-GCM stands in for the paper's cipher).
  Zhao               SHA-256 of an 8-digit MIMIC-IV subject identifier (C5).

python run_timing.py --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip --out results/revision
"""
import argparse
import hashlib
import itertools
import os
import platform
import time
from pathlib import Path

import numpy as np
import pandas as pd
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from run_attacks import RANGES, clean
from run_revision import load_eicu, load_mimic, split
from vitalleak.attacks import dictionary


def records(df, sigs, seed=7):
    aux, tgt = split(df, seed)
    def prep(d):
        d = d.dropna(subset=sigs).copy()
        for s in sigs:
            d[s] = clean(d[s], s)
        d = d.dropna(subset=sigs).astype({s: int for s in sigs})
        return list(zip(*[d[s].tolist() for s in sigs]))
    a, t = prep(aux), prep(tgt)
    order = dictionary(a)
    seen = set(order)
    cand = order + [c for c in itertools.product(*[RANGES[s] for s in sigs]) if c not in seen]
    return cand, t


def enc(c):
    return ",".join(map(str, c)).encode()


def run(cand, targets, make_target, test, n, repeats, rng):
    rows = []
    idx_all = rng.choice(len(targets), size=min(n, len(targets)), replace=False)
    prepared = [make_target(targets[i]) for i in idx_all]
    for r in range(repeats):
        gs, ms = [], []
        for tgt in prepared:
            t0 = time.perf_counter()
            for k, c in enumerate(cand, 1):
                if test(c, tgt):
                    break
            else:
                k = None
            ms.append((time.perf_counter() - t0) * 1000); gs.append(k)
        rows.append((gs, ms))
    return rows


def summarize(design, cls, data, label, rows, what):
    gs = [g for gs, _ in rows for g in gs]
    ms = np.array([x for _, m in rows for x in m])
    rep_means = [np.mean(m) for _, m in rows]
    return {"design": design, "class": cls, "dataset": label, "check_per_guess": what,
            "targets": len(rows[0][0]), "repeats": len(rows),
            "recovered": float(np.mean([g is not None for g in gs])),
            "mean_guesses": round(float(np.mean([g for g in gs if g])), 1),
            "max_guesses": int(max(g for g in gs if g)),
            "mean_ms": round(float(ms.mean()), 3), "median_ms": round(float(np.median(ms)), 3),
            "p95_ms": round(float(np.percentile(ms, 95)), 3), "max_ms": round(float(ms.max()), 3),
            "repeat_mean_sd_ms": round(float(np.std(rep_means, ddof=1)), 3) if len(rows) > 1 else 0.0,
            "data": data}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eicu", required=True); ap.add_argument("--mimic", required=True)
    ap.add_argument("--out", default="results/revision"); ap.add_argument("--repeats", type=int, default=5)
    a = ap.parse_args(); out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    sets = [("eICU-demo", load_eicu(a.eicu)), ("MIMIC-IV-demo", load_mimic(a.mimic))]
    rng = np.random.default_rng(21)
    res = []
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = rsa_key.public_key().public_numbers()
    ec_key = ec.generate_private_key(ec.SECP256R1()); ec_pub = ec_key.public_key()

    for label, df in sets:
        # Xu et al.: digest on the ledger, and the same digest recovered from the RSA signature
        cand, tg = records(df, ["sbp", "dbp"])
        def mk_xu(c):
            sig = rsa_key.sign(enc(c), padding.PKCS1v15(), hashes.SHA256())
            em = pow(int.from_bytes(sig, "big"), pub.e, pub.n).to_bytes(256, "big")
            return em[-32:]                      # digest recovered once from the signature
        rows = run(cand, tg, mk_xu, lambda c, d: hashlib.sha256(enc(c)).digest() == d, 200, a.repeats, rng)
        res.append(summarize("Xu et al. [8]", "C1+C2", "SBP, DBP", label, rows,
                             "SHA-256 (digest read from ledger or recovered from RSA signature)"))

        # Gowthamani et al.: ECDSA verification per guess
        cand, tg = records(df, ["hr", "spo2"])
        def mk_g(c):
            return ec_key.sign(enc(c), ec.ECDSA(hashes.SHA256()))
        def t_g(c, s):
            try:
                ec_pub.verify(s, enc(c), ec.ECDSA(hashes.SHA256())); return True
            except InvalidSignature:
                return False
        rows = run(cand, tg, mk_g, t_g, 100, a.repeats, rng)
        res.append(summarize("Gowthamani et al. [34]", "C2", "HR, SpO2", label, rows,
                             "ECDSA P-256 verification"))

        # Khadidos et al.: message-derived key, guess -> key -> AES-GCM decryption
        cand, tg = records(df, ["hr", "spo2", "rr"])
        def mk_k(c):
            key = hashlib.sha256(enc(c)).digest(); nonce = os.urandom(12)
            return nonce, AESGCM(key).encrypt(nonce, enc(c), None)
        def t_k(c, nc):
            try:
                AESGCM(hashlib.sha256(enc(c)).digest()).decrypt(nc[0], nc[1], None); return True
            except InvalidTag:
                return False
        n_k = 50 if label.startswith("MIMIC") else 100
        rows = run(cand, tg, mk_k, t_k, n_k, 3, rng)
        res.append(summarize("Khadidos et al. [35]", "C3", "HR, SpO2, RR", label, rows,
                             "SHA-256 key derivation + AES-256-GCM decryption"))

    # Bhuvaneshwari et al.: five class labels
    labels = ["no disease", "mild", "moderate", "severe", "critical"]
    rows = run(labels, labels, lambda c: hashlib.sha256(c.encode()).digest(),
               lambda c, d: hashlib.sha256(c.encode()).digest() == d, 5, a.repeats, rng)
    res.append(summarize("Bhuvaneshwari et al. [33]", "C1", "class label (5 values)", "-", rows, "SHA-256"))

    # Zhao et al.: hashed 8-digit identifier, sequential enumeration of 10^7 values
    import io, zipfile
    z = zipfile.ZipFile(a.mimic)
    pts = pd.read_csv(io.BytesIO(z.read(next(n for n in z.namelist() if n.endswith("hosp/patients.csv.gz")))),
                      compression="gzip").subject_id.tolist()
    ids = range(10_000_000, 20_000_000)
    pick = rng.choice(pts, 20, replace=False)
    rows = []
    for r in range(2):
        gs, ms = [], []
        for sid in pick:
            d = hashlib.sha256(str(sid).encode()).digest()
            t0 = time.perf_counter()
            for k, c in enumerate(ids, 1):
                if hashlib.sha256(str(c).encode()).digest() == d:
                    break
            ms.append((time.perf_counter() - t0) * 1000); gs.append(k)
        rows.append((gs, ms))
    s = summarize("Zhao et al. [36]", "C5", "MIMIC-IV subject ID", "MIMIC-IV-demo", rows, "SHA-256")
    t0 = time.perf_counter()
    for c in range(10_000_000, 11_000_000):
        hashlib.sha256(str(c).encode()).digest()
    s["full_space_s_estimate"] = round((time.perf_counter() - t0) * 10, 1)
    res.append(s)

    env = {"cpu": platform.processor() or platform.machine(), "python": platform.python_version(),
           "cores_used": 1, "cpu_model": open("/proc/cpuinfo").read().split("model name")[1].split("\n")[0].strip(": ")}
    df = pd.DataFrame(res)
    for k, v in env.items():
        df[f"env_{k}"] = v
    df.to_csv(out / "timing.csv", index=False)
    print(df.drop(columns=[c for c in df if c.startswith("env_")]).to_string(index=False)); print(env)


if __name__ == "__main__":
    main()
