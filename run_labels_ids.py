"""Diagnosis-code and identifier attacks on the MIMIC-IV demo."""
import hashlib, io, sys, time, zipfile
import numpy as np, pandas as pd
from vitalleak.attacks import entropies, dictionary, guesses_needed, summarize, split_patients

z = zipfile.ZipFile(sys.argv[1]); out = sys.argv[2]
read = lambda suffix: pd.read_csv(io.BytesIO(z.read(next(n for n in z.namelist() if n.endswith(suffix)))), compression="gzip")
dx = read("hosp/diagnoses_icd.csv.gz").rename(columns={"subject_id": "patient"})
dx["code"] = dx.icd_version.astype(str) + ":" + dx.icd_code.astype(str)
tr, te = split_patients(dx)
order = dictionary(tr.code)
g = guesses_needed(te.code, order)
seen = g <= len(order)
rows = [{"target": "ICD diagnosis code", **{k: round(v, 3) for k, v in entropies(dx.code).items()},
         **{f"dict_{k}": round(v, 3) for k, v in summarize(g, len(order)).items()}}]
# primary diagnosis only (seq_num 1)
p = dx[dx.seq_num == 1]; tr1, te1 = split_patients(p)
o1 = dictionary(tr1.code); g1 = guesses_needed(te1.code, o1)
rows.append({"target": "primary ICD code", **{k: round(v, 3) for k, v in entropies(p.code).items()},
             **{f"dict_{k}": round(v, 3) for k, v in summarize(g1, len(o1)).items()}})
pd.DataFrame(rows).to_csv(f"{out}/labels.csv", index=False)

# identifier: MIMIC subject_id is an 8-digit number starting with 1
pts = read("hosp/patients.csv.gz").subject_id
lo, hi = 10_000_000, 20_000_000
rng = np.random.default_rng(3); res = []
for sid in rng.choice(pts, 3, replace=False):
    target = hashlib.sha256(str(sid).encode()).digest()
    t0 = time.perf_counter(); n = None
    for i, c in enumerate(range(lo, hi), 1):
        if hashlib.sha256(str(c).encode()).digest() == target:
            n = i; break
    res.append({"id_space": hi - lo, "guesses": n, "seconds_python_1core": round(time.perf_counter() - t0, 2)})
pd.DataFrame(res).to_csv(f"{out}/ids.csv", index=False)
print(pd.DataFrame(rows).T); print(pd.DataFrame(res))
