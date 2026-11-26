"""Robustness checks: unknown encoding, and patient-level bootstrap intervals.

python run_extra.py --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip --out results
"""
import argparse, hashlib, itertools, json, time
from pathlib import Path
import numpy as np, pandas as pd
from run_attacks import load_eicu, load_mimic, clean, RANGES
from vitalleak.attacks import dictionary, split_patients


def formats():
    """Plausible serialisations of a (systolic, diastolic) reading."""
    out = []
    for sep in [",", ";", " ", "|", ":", "/", "-", "\t"]:
        for dec in (0, 1, 2):
            out.append(lambda a, b, s=sep, d=dec: f"{a:.{d}f}{s}{b:.{d}f}")
    names = [("sbp", "dbp"), ("systolic", "diastolic"), ("SBP", "DBP"), ("sys", "dia"), ("bp_sys", "bp_dia")]
    for (x, y), dec, sp in itertools.product(names, (0, 1), (True, False)):
        for order in (0, 1):
            def f(a, b, x=x, y=y, d=dec, sp=sp, o=order):
                va, vb = (round(a, d) if d else int(a)), (round(b, d) if d else int(b))
                obj = {x: va, y: vb} if o == 0 else {y: vb, x: va}
                return json.dumps(obj, separators=None if sp else (",", ":"))
            out.append(f)
    return out


def unknown_format(df, label, runs=100):
    sub = df.dropna(subset=["sbp", "dbp"]).copy()
    for s in ("sbp", "dbp"):
        sub[s] = clean(sub[s], s)
    sub = sub.dropna(subset=["sbp", "dbp"]).astype({"sbp": int, "dbp": int})
    train, test = split_patients(sub)
    order = dictionary(list(zip(train.sbp, train.dbp)))
    seen = set(order)
    cand = order + [t for t in itertools.product(RANGES["sbp"], RANGES["dbp"]) if t not in seen]
    F = formats()
    rng = np.random.default_rng(11)
    tests = list(zip(test.sbp, test.dbp))
    ms, gs, ok = [], [], 0
    for i in rng.choice(len(tests), runs, replace=False):
        fi = rng.integers(len(F))
        target = hashlib.sha256(F[fi](*tests[i]).encode()).digest()
        t0 = time.perf_counter(); n = 0; found = False
        for c in cand:                       # candidate-major: every format per value
            for f in F:
                n += 1
                if hashlib.sha256(f(*c).encode()).digest() == target:
                    found = True; break
            if found: break
        ms.append((time.perf_counter() - t0) * 1000); gs.append(n); ok += found
    return {"dataset": label, "formats": len(F), "runs": runs, "recovered": ok / runs,
            "mean_guesses": round(float(np.mean(gs))), "mean_ms": round(float(np.mean(ms)), 1),
            "p95_ms": round(float(np.percentile(ms, 95)), 1), "max_ms": round(float(np.max(ms)), 1)}


def bootstrap(df, label, B=300):
    train, test = split_patients(df)
    rows = []
    rng = np.random.default_rng(5)
    for sig in RANGES:
        if sig not in df:
            continue
        order = dictionary(clean(train[sig], sig), RANGES[sig])
        rank = {v: i + 1 for i, v in enumerate(order)}
        per = []
        for _, g in test.groupby("patient"):
            v = clean(g[sig], sig)
            if len(v):
                per.append(np.array([rank.get(x, len(order) + 1) for x in v]))
        if len(per) < 5:
            continue
        sums = np.array([p.sum() for p in per]); cnts = np.array([len(p) for p in per])
        within10 = np.array([(p <= 10).sum() for p in per])
        bm, bw = [], []
        for _ in range(B):
            k = rng.integers(len(per), size=len(per))
            bm.append(sums[k].sum() / cnts[k].sum()); bw.append(within10[k].sum() / cnts[k].sum())
        rows.append({"dataset": label, "signal": sig, "test_patients": len(per),
                     "mean_guesses": round(sums.sum() / cnts.sum(), 2),
                     "ci_low": round(float(np.percentile(bm, 2.5)), 2), "ci_high": round(float(np.percentile(bm, 97.5)), 2),
                     "within_10": round(within10.sum() / cnts.sum(), 3),
                     "w10_low": round(float(np.percentile(bw, 2.5)), 3), "w10_high": round(float(np.percentile(bw, 97.5)), 3)})
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--eicu"); ap.add_argument("--mimic"); ap.add_argument("--out", default="results")
    a = ap.parse_args(); out = Path(a.out)
    sets = [("eICU-demo", load_eicu(a.eicu)), ("MIMIC-IV-demo", load_mimic(a.mimic))]
    pd.DataFrame([unknown_format(df, n) for n, df in sets]).to_csv(out / "unknown-format.csv", index=False)
    pd.DataFrame([r for n, df in sets for r in bootstrap(df, n)]).to_csv(out / "bootstrap.csv", index=False)
    print(pd.read_csv(out / "unknown-format.csv").to_string(index=False))
    print(pd.read_csv(out / "bootstrap.csv").to_string(index=False))
