"""End-to-end attack on a design confirmed after the first timing run (Dec 2026).

SoutheastCon 2025 framework (screen id 143):
  S_i(t) = raw data | timestamp | metadata
  H_i    = SHA-256(S_i(t)) stored on chain
  K_sig  = signature of H_i, opened with the device public key (H_i = Decrypt(K_sig, K_pub)),
           so H_i is readable from the chain either way.

Assumptions stated in the paper text: the reading is a heart rate (their ECG monitor example);
the metadata is the device identifier, which the chain already shows next to the transaction;
the timestamp is not on chain, so the attacker only knows the block time and tries every second
in a +-W s window. W = 30 by default, also run with W = 300.

python run_timing_extra.py --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip --out results/revision
"""
import argparse
import hashlib
import time
from pathlib import Path

import numpy as np
import pandas as pd

from run_timing import records, summarize
from run_revision import load_eicu, load_mimic


def attack(cand, targets, window, n, repeats, rng, dev="ecg-monitor-07"):
    idx = rng.choice(len(targets), size=min(n, len(targets)), replace=False)
    rows = []
    for _ in range(repeats):
        gs, ms = [], []
        for i in idx:
            hr = targets[i][0]
            t_true = 1_700_000_000 + int(rng.integers(0, 86_400))
            block_t = t_true + int(rng.integers(-window, window + 1))   # block time seen on chain
            h = hashlib.sha256(f"{hr}|{t_true}|{dev}".encode()).digest()
            t0 = time.perf_counter(); k = 0; found = None
            for (c,) in cand:
                for off in range(-window, window + 1):
                    k += 1
                    if hashlib.sha256(f"{c}|{block_t + off}|{dev}".encode()).digest() == h:
                        found = k; break
                if found:
                    break
            ms.append((time.perf_counter() - t0) * 1000); gs.append(found)
        rows.append((gs, ms))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eicu", required=True); ap.add_argument("--mimic", required=True)
    ap.add_argument("--out", default="results/revision"); ap.add_argument("--repeats", type=int, default=3)
    a = ap.parse_args(); out = Path(a.out)
    rng = np.random.default_rng(33)
    res = []
    for label, df in [("eICU-demo", load_eicu(a.eicu)), ("MIMIC-IV-demo", load_mimic(a.mimic))]:
        cand, tg = records(df, ["hr"])
        for w in (30, 300):
            rows = attack(cand, tg, w, 100, a.repeats, rng)
            s = summarize("SoutheastCon 2025 [new]", "C1+C2", f"HR, timestamp +-{w} s", label, rows,
                          "SHA-256 over value|timestamp|device ID (digest on chain or opened from signature)")
            s["window_s"] = w
            res.append(s)
    df = pd.DataFrame(res)
    df.to_csv(out / "timing-extra.csv", index=False)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
