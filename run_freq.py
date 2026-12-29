"""Frequency analysis on deterministic tags over 20 patient-disjoint splits."""
import sys
import numpy as np, pandas as pd
from collections import Counter
from run_revision import load_eicu, load_mimic, split
from run_attacks import clean
from vitalleak.attacks import frequency_attack

sets = [("eICU-demo", load_eicu(sys.argv[1])), ("MIMIC-IV-demo", load_mimic(sys.argv[2]))]
rows = []
for label, df in sets:
    for sig in ("spo2", "rr", "hr", "temp"):
        accs, base = [], []
        for s in range(20):
            a, t = split(df, 1000 + s)
            te, tr = clean(t[sig], sig).tolist(), clean(a[sig], sig).tolist()
            if len(te) < 50:
                continue
            accs.append(frequency_attack(te, tr))
            base.append(Counter(te).most_common(1)[0][1] / len(te))
        if accs:
            rows.append({"dataset": label, "signal": sig, "splits": len(accs),
                         "acc_mean": round(np.mean(accs), 3), "acc_min": round(min(accs), 3),
                         "acc_max": round(max(accs), 3), "mode_baseline": round(np.mean(base), 3)})
pd.DataFrame(rows).to_csv(sys.argv[3], index=False)
print(pd.DataFrame(rows).to_string(index=False))
