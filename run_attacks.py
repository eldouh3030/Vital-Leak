"""Run all guessing attacks on the eICU demo and MIMIC-IV demo vital signs.

Usage: python run_attacks.py --eicu vitalPeriodic.csv.gz --mimic mimic-iv-demo.zip --out results
"""
import argparse
import io
import json
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

from vitalleak.attacks import (entropies, dictionary, guesses_needed, summarize,
                               stream_guesses, hash_attack, hash_rate,
                               frequency_attack, split_patients)

# plausible clinical ranges at the resolution devices report (integers)
RANGES = {"hr": range(20, 251), "spo2": range(50, 101), "rr": range(0, 71),
          "sbp": range(40, 271), "dbp": range(20, 181), "map": range(30, 201),
          "temp": [round(35 + i / 10, 1) for i in range(0, 71)]}

EICU_COLS = {"heartrate": "hr", "sao2": "spo2", "respiration": "rr",
             "systemicsystolic": "sbp", "systemicdiastolic": "dbp",
             "systemicmean": "map", "temperature": "temp"}
MIMIC_ITEMS = {220045: "hr", 220277: "spo2", 220210: "rr", 220179: "sbp",
               220180: "dbp", 220181: "map", 223762: "temp"}


def load_eicu(path):
    df = pd.read_csv(path, usecols=["patientunitstayid", "observationoffset", *EICU_COLS])
    df = df.rename(columns={"patientunitstayid": "patient", "observationoffset": "t", **EICU_COLS})
    return df.sort_values(["patient", "t"])


def load_mimic(path):
    z = zipfile.ZipFile(path)
    name = next(n for n in z.namelist() if n.endswith("icu/chartevents.csv.gz"))
    ce = pd.read_csv(io.BytesIO(z.read(name)), compression="gzip",
                     usecols=["stay_id", "charttime", "itemid", "valuenum"])
    ce = ce[ce.itemid.isin(MIMIC_ITEMS)]
    ce["sig"] = ce.itemid.map(MIMIC_ITEMS)
    df = ce.pivot_table(index=["stay_id", "charttime"], columns="sig", values="valuenum", aggfunc="first").reset_index()
    return df.rename(columns={"stay_id": "patient", "charttime": "t"}).sort_values(["patient", "t"])


def clean(series, sig):
    s = series.dropna()
    if sig == "temp":
        s = s.round(1)
        return s[(s >= 35) & (s <= 42)]
    s = s.round().astype(int)
    r = RANGES[sig]
    return s[(s >= r.start) & (s < r.stop)]


def per_signal(df, label):
    train, test = split_patients(df)
    rows = []
    for sig in RANGES:
        if sig not in df:
            continue
        tr, te = clean(train[sig], sig), clean(test[sig], sig)
        if len(te) < 50:
            continue
        e = entropies(clean(df[sig], sig))
        order = dictionary(tr, RANGES[sig])
        s = summarize(guesses_needed(te, order), len(order))
        # stream attack on each test patient
        sg = []
        for _, g in test.groupby("patient"):
            v = clean(g[sig], sig).tolist()
            if len(v) > 1:
                sg.append(stream_guesses(v, list(RANGES[sig]), order))
        sg = np.concatenate(sg) if sg else np.array([np.nan])
        rows.append({"dataset": label, "signal": sig, "readings": int(len(clean(df[sig], sig))),
                     **{k: round(v, 3) for k, v in e.items()},
                     **{f"dict_{k}": round(v, 3) for k, v in s.items()},
                     "stream_mean_guesses": round(float(np.nanmean(sg)), 2),
                     "stream_median_guesses": float(np.nanmedian(sg)),
                     "frequency_attack_acc": round(frequency_attack(te.tolist(), tr.tolist()), 3)})
    return pd.DataFrame(rows)


def tuple_attack(df, sigs, label, real_hash_samples=200):
    """Hash of a whole reading (several signals), as in ledger-anchored designs."""
    sub = df.dropna(subset=sigs).copy()
    for s in sigs:
        sub[s] = clean(sub[s], s)
    sub = sub.dropna(subset=sigs)
    for s in sigs:
        if s != "temp":
            sub[s] = sub[s].astype(int)
    train, test = split_patients(sub)
    key = lambda d: list(zip(*[d[s].tolist() for s in sigs]))
    order = dictionary(key(train))
    g = guesses_needed(key(test), order)
    space = int(np.prod([len(RANGES[s]) for s in sigs]))
    res = {"dataset": label, "fields": "+".join(sigs), "readings": int(len(sub)),
           "space": space, "space_bits": round(float(np.log2(space)), 1),
           **{k: round(v, 4) for k, v in entropies(key(sub)).items()},
           **{f"dict_{k}": round(v, 4) for k, v in summarize(g, len(order)).items()},
           "unseen_in_dict": round(float(np.mean(g > len(order))), 4)}
    # real SHA-256 runs: dictionary order, then the full grid for unseen tuples
    rng = np.random.default_rng(1)
    tests = key(test)
    idx = rng.choice(len(tests), size=min(real_hash_samples, len(tests)), replace=False)
    grid = [t for t in __import__("itertools").product(*[RANGES[s] for s in sigs])]
    seen = set(order)
    cand = order + [t for t in grid if t not in seen]
    fmt = ",".join(["{}"] * len(sigs))
    times, gs = [], []
    import hashlib
    for i in idx:
        target = hashlib.sha256(fmt.format(*tests[i]).encode()).digest()
        n, sec, v = hash_attack(target, cand, fmt=fmt)
        gs.append(n); times.append(sec * 1000)
    res.update({"real_runs": len(idx), "real_recovered": float(np.mean([x is not None for x in gs])), "real_mean_guesses": round(float(np.mean([x for x in gs if x])), 1), "real_max_guesses": int(max(x for x in gs if x)),
                "real_mean_ms": round(float(np.mean(times)), 2), "real_p95_ms": round(float(np.percentile(times, 95)), 2),
                "real_max_ms": round(float(np.max(times)), 2)})
    return res


def metadata_leak(df, label):
    """Mode byte and payload length when a design marks critical readings."""
    d = df.dropna(subset=["hr", "spo2"]).copy()
    crit = (d.spo2 < 90) | (d.hr > 130) | (d.hr < 40)
    # JSON payload length as sent by many designs
    length = d.apply(lambda r: len(json.dumps({"hr": int(r.hr), "spo2": int(r.spo2)})), axis=1)
    hr3 = (d.hr >= 100)
    # Bayes guess of hr>=100 from the observed length, against the majority baseline
    m = pd.DataFrame({"L": length, "y": hr3}).groupby("L").y.mean()
    pred = length.map(m) >= 0.5
    acc_len = float(np.mean(pred == hr3))
    base = float(max(hr3.mean(), 1 - hr3.mean()))
    pts = d.assign(c=crit).groupby("patient").c.any()
    return {"dataset": label, "readings": int(len(d)), "critical_rate": round(float(crit.mean()), 4),
            "mode_byte_accuracy": 1.0, "patients_with_alarm": int(pts.sum()), "patients": int(len(pts)),
            "length_reveals_hr_ge_100_acc": round(acc_len, 4), "majority_baseline": round(base, 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eicu"); ap.add_argument("--mimic"); ap.add_argument("--out", default="results")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(exist_ok=True)
    sets = []
    if a.eicu: sets.append(("eICU-demo", load_eicu(a.eicu)))
    if a.mimic: sets.append(("MIMIC-IV-demo", load_mimic(a.mimic)))
    pd.concat([per_signal(df, n) for n, df in sets]).to_csv(out / "signals.csv", index=False)
    tup = []
    for n, df in sets:
        for sigs in (["sbp", "dbp"], ["hr", "spo2"], ["hr", "spo2", "rr"]):
            if all(s in df for s in sigs):
                tup.append(tuple_attack(df, sigs, n))
    pd.DataFrame(tup).to_csv(out / "tuples.csv", index=False)
    pd.DataFrame([metadata_leak(df, n) for n, df in sets]).to_csv(out / "metadata.csv", index=False)
    pd.DataFrame([{"algo": h, "hashes_per_s_python": round(hash_rate(h))} for h in ("sha256", "sha3_256", "blake2s")]).to_csv(out / "rates.csv", index=False)
    print("done")


if __name__ == "__main__":
    main()
