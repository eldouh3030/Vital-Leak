"""Revision experiments (IJIES review, Dec 2026).

1. Patient-disjoint cohorts with explicit counts (patients, ICU stays, readings).
2. Guessing entropy G computed on the SAME target readings that the dictionary
   attack is scored on, so that Dict >= G holds by construction.
3. Patient-level bootstrap intervals, 20 repeated random splits, and a
   cross-database setting (dictionary from one database, targets from the other).
4. Joint guesswork of multi-signal records against the sum of the per-signal
   bits that a naive checker would assign.

python run_revision.py --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip \
       [--eicu-patient data/patient.csv.gz] --out results/revision
"""
import argparse
import io
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

from run_attacks import EICU_COLS, MIMIC_ITEMS, RANGES, clean
from vitalleak.attacks import dictionary, entropies, guesses_needed, stream_guesses

SIGS = list(RANGES)
SPLITS = 20
BOOT = 300


# ---------------------------------------------------------------- loading
def load_eicu(path, patient_path="data/patient.csv.gz"):
    df = pd.read_csv(path, usecols=["patientunitstayid", "observationoffset", *EICU_COLS])
    df = df.rename(columns={"patientunitstayid": "stay", "observationoffset": "t", **EICU_COLS})
    if patient_path and Path(patient_path).exists():
        p = pd.read_csv(patient_path, usecols=["patientunitstayid", "uniquepid"])
        df = df.merge(p.rename(columns={"patientunitstayid": "stay", "uniquepid": "patient"}), on="stay")
    else:  # no patient table: each stay is its own unit
        df["patient"] = df["stay"]
    return df.sort_values(["patient", "stay", "t"])


def load_mimic(path):
    z = zipfile.ZipFile(path)
    name = next(n for n in z.namelist() if n.endswith("icu/chartevents.csv.gz"))
    ce = pd.read_csv(io.BytesIO(z.read(name)), compression="gzip",
                     usecols=["subject_id", "stay_id", "charttime", "itemid", "valuenum"])
    ce = ce[ce.itemid.isin(MIMIC_ITEMS)]
    ce["sig"] = ce.itemid.map(MIMIC_ITEMS)
    df = ce.pivot_table(index=["subject_id", "stay_id", "charttime"], columns="sig",
                        values="valuenum", aggfunc="first").reset_index()
    df = df.rename(columns={"subject_id": "patient", "stay_id": "stay", "charttime": "t"})
    return df.sort_values(["patient", "stay", "t"])


def split(df, seed, frac=0.3):
    ids = np.array(sorted(df["patient"].unique()))
    rng = np.random.default_rng(seed)
    rng.shuffle(ids)
    k = max(1, int(round(len(ids) * frac)))
    test = set(ids[:k].tolist())
    m = df["patient"].isin(test)
    return df[~m], df[m]


def massey(values):
    return entropies(list(values))["guesswork"]


# ---------------------------------------------------------------- 1. cohorts
def cohorts(df, label, seed=7):
    aux, tgt = split(df, seed)
    rows = []
    for sig in SIGS:
        if sig not in df:
            continue
        r = {"dataset": label, "signal": sig}
        for part, d in (("all", df), ("aux", aux), ("target", tgt)):
            c = d.loc[clean(d[sig], sig).index]
            r[f"{part}_patients"] = int(c["patient"].nunique())
            r[f"{part}_stays"] = int(c["stay"].nunique())
            r[f"{part}_readings"] = int(len(c))
        raw = int(df[sig].notna().sum())
        r["excluded_out_of_range"] = raw - r["all_readings"]
        rows.append(r)
    return rows


# ---------------------------------------------------------------- 2+3. signals
def per_patient_ranks(tgt, sig, order):
    rank = {v: i + 1 for i, v in enumerate(order)}
    miss = len(order) + 1
    out = []
    for _, g in tgt.groupby("patient"):
        v = clean(g[sig], sig)
        if len(v):
            out.append(np.array([rank.get(x, miss) for x in v]))
    return out


def boot_ci(per, rng):
    sums = np.array([p.sum() for p in per]); cnts = np.array([len(p) for p in per])
    w10 = np.array([(p <= 10).sum() for p in per])
    bm, bw = [], []
    for _ in range(BOOT):
        k = rng.integers(len(per), size=len(per))
        bm.append(sums[k].sum() / cnts[k].sum()); bw.append(w10[k].sum() / cnts[k].sum())
    return (np.percentile(bm, [2.5, 97.5]), np.percentile(bw, [2.5, 97.5]))


def signals(sets):
    rows, rep = [], []
    rng = np.random.default_rng(5)
    for label, df in sets:
        aux, tgt = split(df, 7)
        for sig in SIGS:
            if sig not in df:
                continue
            tr, te = clean(aux[sig], sig), clean(tgt[sig], sig)
            if len(te) < 50:
                continue
            order = dictionary(tr, RANGES[sig])
            g = guesses_needed(te, order)
            per = per_patient_ranks(tgt, sig, order)
            (ml, mh), (wl, wh) = boot_ci(per, rng)
            # stream attack inside each target stay
            sg = []
            for _, s in tgt.groupby("stay"):
                v = clean(s[sig], sig).tolist()
                if len(v) > 1:
                    sg.append(stream_guesses(v, list(RANGES[sig]), order))
            sg = np.concatenate(sg)
            e_t = entropies(te.tolist())
            rows.append({"dataset": label, "signal": sig,
                         "target_patients": len(per), "target_readings": int(len(te)),
                         "H_target": round(e_t["shannon_bits"], 2),
                         "Hmin_target": round(e_t["min_entropy_bits"], 2),
                         "G_target": round(e_t["guesswork"], 2),
                         "G_aux": round(massey(tr), 2),
                         "dict_mean": round(float(g.mean()), 2),
                         "dict_ci_low": round(ml, 2), "dict_ci_high": round(mh, 2),
                         "within10": round(float((g <= 10).mean()), 3),
                         "w10_low": round(wl, 3), "w10_high": round(wh, 3),
                         "stream_mean": round(float(sg.mean()), 2),
                         "dict_minus_G": round(float(g.mean()) - e_t["guesswork"], 3)})
            # repeated patient-disjoint splits
            for s in range(SPLITS):
                a2, t2 = split(df, 1000 + s)
                tr2, te2 = clean(a2[sig], sig), clean(t2[sig], sig)
                if len(te2) < 50:
                    continue
                g2 = guesses_needed(te2, dictionary(tr2, RANGES[sig]))
                rep.append({"dataset": label, "signal": sig, "split": s,
                            "G_target": massey(te2), "dict_mean": float(g2.mean()),
                            "within10": float((g2 <= 10).mean())})
    rep = pd.DataFrame(rep)
    agg = rep.groupby(["dataset", "signal"]).agg(
        splits=("split", "count"), dict_mean_avg=("dict_mean", "mean"), dict_mean_sd=("dict_mean", "std"),
        dict_mean_min=("dict_mean", "min"), dict_mean_max=("dict_mean", "max"),
        within10_avg=("within10", "mean"), within10_sd=("within10", "std"),
        gap_min=("dict_mean", lambda s: 0)).reset_index()
    gap = (rep.dict_mean - rep.G_target).groupby([rep.dataset, rep.signal]).min().rename("min_dict_minus_G")
    agg = agg.drop(columns="gap_min").merge(gap.reset_index(), on=["dataset", "signal"])
    return pd.DataFrame(rows), agg.round(3)


def cross(sets):
    """Dictionary from one database, targets from the other (whole databases)."""
    d = dict(sets)
    rows = []
    for src, dst in (("eICU-demo", "MIMIC-IV-demo"), ("MIMIC-IV-demo", "eICU-demo")):
        for sig in SIGS:
            if sig not in d[src] or sig not in d[dst]:
                continue
            tr, te = clean(d[src][sig], sig), clean(d[dst][sig], sig)
            g = guesses_needed(te, dictionary(tr, RANGES[sig]))
            _, own_t = split(d[dst], 7)
            own_a, _ = split(d[dst], 7)
            g_own = guesses_needed(clean(own_t[sig], sig), dictionary(clean(own_a[sig], sig), RANGES[sig]))
            rows.append({"aux": src, "target": dst, "signal": sig,
                         "G_target": round(massey(te), 2),
                         "cross_dict_mean": round(float(g.mean()), 2),
                         "cross_within10": round(float((g <= 10).mean()), 3),
                         "same_db_dict_mean": round(float(g_own.mean()), 2)})
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- 4. joint vs sum
def joint(sets):
    rows = []
    for label, df in sets:
        aux, tgt = split(df, 7)
        for sigs in (["sbp", "dbp"], ["hr", "spo2"], ["hr", "spo2", "rr"], ["sbp", "dbp", "map"]):
            if not all(s in df for s in sigs):
                continue
            sub = tgt.dropna(subset=sigs).copy()
            for s in sigs:
                sub[s] = clean(sub[s], s)
            sub = sub.dropna(subset=sigs)
            if len(sub) < 50:
                continue
            key = list(zip(*[sub[s].tolist() for s in sigs]))
            G_joint = massey(key)
            sum_bits = sum(np.log2(massey(sub[s].tolist())) for s in sigs)
            space_bits = sum(np.log2(len(RANGES[s])) for s in sigs)
            # dictionary from aux records
            a = aux.dropna(subset=sigs).copy()
            for s in sigs:
                a[s] = clean(a[s], s)
            a = a.dropna(subset=sigs)
            order = dictionary(list(zip(*[a[s].tolist() for s in sigs])))
            g = guesses_needed(key, order)
            seen = g <= len(order)
            rows.append({"dataset": label, "fields": "+".join(sigs), "target_readings": len(key),
                         "range_bits": round(space_bits, 1),
                         "sum_single_G_bits": round(sum_bits, 2),
                         "joint_G": round(G_joint, 1), "joint_G_bits": round(np.log2(G_joint), 2),
                         "overstatement_bits": round(sum_bits - np.log2(G_joint), 2),
                         "dict_coverage": round(float(seen.mean()), 3),
                         "dict_mean_seen": round(float(g[seen].mean()), 1) if seen.any() else None})
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eicu", required=True); ap.add_argument("--mimic", required=True)
    ap.add_argument("--eicu-patient"); ap.add_argument("--out", default="results/revision")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    sets = [("eICU-demo", load_eicu(a.eicu, a.eicu_patient or "data/patient.csv.gz")), ("MIMIC-IV-demo", load_mimic(a.mimic))]
    pd.DataFrame([r for n, d in sets for r in cohorts(d, n)]).to_csv(out / "cohorts.csv", index=False)
    s, rep = signals(sets)
    s.to_csv(out / "signals.csv", index=False); rep.to_csv(out / "splits.csv", index=False)
    cross(sets).to_csv(out / "cross.csv", index=False)
    joint(sets).to_csv(out / "joint.csv", index=False)
    for f in ("cohorts", "signals", "splits", "cross", "joint"):
        print(f"== {f}"); print(pd.read_csv(out / f"{f}.csv").to_string(index=False))


if __name__ == "__main__":
    main()
