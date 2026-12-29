"""Metadata leakage with denominators, patient-level bootstrap CIs and a negative control."""
import json, sys
import numpy as np, pandas as pd
from run_revision import load_eicu, load_mimic

rng = np.random.default_rng(9)
rows = []
for label, df in [("eICU-demo", load_eicu(sys.argv[1])), ("MIMIC-IV-demo", load_mimic(sys.argv[2]))]:
    d = df.dropna(subset=["hr", "spo2"]).copy()
    d = d[(d.hr.between(20, 250)) & (d.spo2.between(50, 100))]
    d["crit"] = (d.spo2 < 90) | (d.hr > 130) | (d.hr < 40)
    d["y"] = d.hr >= 100
    d["L"] = [len(json.dumps({"hr": int(h), "spo2": int(s)})) for h, s in zip(d.hr, d.spo2)]
    # negative control: a length that does not depend on HR (zero-padded to 3 digits)
    d["Lc"] = [len(json.dumps({"hr": f"{int(h):03d}", "spo2": int(s)})) for h, s in zip(d.hr, d.spo2)]
    pats = d.patient.unique()
    def stats(sub):
        m = sub.groupby("L").y.mean(); acc = float(((sub.L.map(m) >= .5) == sub.y).mean())
        mc = sub.groupby("Lc").y.mean(); accc = float(((sub.Lc.map(mc) >= .5) == sub.y).mean())
        base = float(max(sub.y.mean(), 1 - sub.y.mean()))
        return float(sub.crit.mean()), acc, accc, base
    cr, acc, accc, base = stats(d)
    groups = {p: g for p, g in d.groupby("patient")}
    B = []
    for _ in range(200):
        s = pd.concat([groups[p] for p in rng.choice(pats, len(pats))])
        B.append(stats(s))
    B = np.array(B)
    ci = lambda j: f"{np.percentile(B[:, j], 2.5):.3f}-{np.percentile(B[:, j], 97.5):.3f}"
    pa = d.groupby("patient").crit.any()
    rows.append({"dataset": label, "readings_hr_spo2": len(d), "patients": len(pats),
                 "stays": d.stay.nunique(), "critical_rate": round(cr, 4), "critical_rate_ci": ci(0),
                 "patients_with_critical": int(pa.sum()),
                 "length_acc": round(acc, 3), "length_acc_ci": ci(1),
                 "control_acc": round(accc, 3), "majority_baseline": round(base, 3), "baseline_ci": ci(3)})
pd.DataFrame(rows).to_csv(sys.argv[3], index=False)
print(pd.DataFrame(rows).T.to_string())
