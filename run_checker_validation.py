"""Run the checker on every coded design file and compare with the manual verdict.

Positives: the ten designs confirmed from the full text (an exposure was found by reading).
Negatives: designs read in full and judged not to expose a public verifier
(keyed MAC, hash over ciphertext, hidden salt, our fixed design).
A design counts as flagged if any exposure gets LEAK, WEAK, UNKNOWN or EQUALITY.
The manual verdicts were made by the same authors who wrote the design files,
so this checks consistency of the tool with our reading, not independent accuracy.

python run_checker_validation.py --out results/revision
"""
import argparse
from pathlib import Path
import pandas as pd
from vitalleak.checker import check, load

MANUAL = {  # design file: (manual verdict, manual class)
    "xu2026": ("exposes", "C1+C2"), "hbw2026": ("exposes", "C1"), "khadidos2022": ("exposes", "C3"),
    "wcmc2021": ("exposes", "C5"), "automatika2025": ("exposes", "C2"), "iasc2022": ("exposes", "C1"),
    "info2021": ("exposes", "C1"), "iot2025": ("exposes", "C1"), "das2025": ("exposes", "C1+C2"),
    "scirep2026fp": ("exposes", "C4"),
    "divya2025": ("safe", ""), "access2025": ("safe", ""), "caot-fix": ("safe", ""),
    "ppna2026": ("safe", ""), "icercs2024": ("safe", ""), "aip2023": ("safe", ""), "icwite2024": ("safe", ""),
}
FLAG = {"LEAK", "WEAK", "UNKNOWN", "EQUALITY"}

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", default="results/revision"); a = ap.parse_args()
    rows = []
    for name, (man, mcls) in MANUAL.items():
        fs = check(load(f"designs/{name}.json"))
        flagged = [f for f in fs if f.verdict in FLAG]
        classes = sorted({f.cls for f in flagged})
        tool = "exposes" if flagged else "safe"
        cls_ok = (not mcls) or set(mcls.split("+")) <= set(classes)
        rows.append(dict(design=name, manual=man, manual_class=mcls, tool=tool,
                         tool_classes="+".join(classes), verdicts=";".join(f"{f.exposure}:{f.verdict}" for f in fs),
                         agree=(tool == man) and cls_ok))
    df = pd.DataFrame(rows); df.to_csv(Path(a.out) / "checker-validation.csv", index=False)
    print(df.to_string(index=False))
    pos = df[df.manual == "exposes"]; neg = df[df.manual == "safe"]
    print(f"flagged {int((pos.tool=='exposes').sum())}/{len(pos)} exposing; class right {int(pos.agree.sum())}/{len(pos)}; "
          f"safe {int((neg.tool=='safe').sum())}/{len(neg)} negatives")

if __name__ == "__main__":
    main()
