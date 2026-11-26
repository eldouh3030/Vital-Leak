"""Figures for the paper. Run from the tool folder after the experiments."""
import itertools
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from run_attacks import load_eicu, load_mimic, clean, RANGES
from vitalleak.attacks import dictionary, guesses_needed, split_patients

R = Path("results"); F = Path("figures"); F.mkdir(exist_ok=True)
BLUE, ORANGE, INK, MUTED = "#2a78d6", "#eb6834", "#222222", "#777777"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": MUTED,
                     "axes.labelcolor": INK, "xtick.color": INK, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "savefig.dpi": 300})


def fig_flow():
    fig, ax = plt.subplots(figsize=(7.4, 4.2)); ax.axis("off")
    boxes = [(0.5, 0.92, "Scopus search, 2018 to 2026\n701 records (497 articles, 204 conference papers)"),
             (0.5, 0.72, "Sentence-level screen of abstracts\n211 records name a hash, signature, tag or deduplication"),
             (0.5, 0.52, "Manual reading of the matching sentences\n71 candidate designs"),
             (0.5, 0.30, "Coding of the 71 designs\n14 read in full text, 57 from the abstract"),
             (0.5, 0.08, "30 designs expose a guessable value\n5 confirmed in full text, 25 at abstract level")]
    side = [(1.22, 0.82, "490 excluded:\nno such construct"),
            (1.22, 0.62, "140 excluded: surveys,\nnon-health, no exposed value"),
            (1.22, 0.19, "41 not counted: unclear 27,\nknown SE 6, safe or out 8")]
    for x, y, t in boxes:
        ax.text(x, y, t, ha="center", va="center", color=INK,
                bbox=dict(boxstyle="round,pad=0.45", fc="#f3f6fb", ec=BLUE, lw=1))
    for x, y, t in side:
        ax.text(x, y, t, ha="center", va="center", color=INK, fontsize=8,
                bbox=dict(boxstyle="round,pad=0.4", fc="white", ec=MUTED, lw=0.8))
    for y0, y1 in [(0.87, 0.77), (0.67, 0.57), (0.47, 0.35), (0.25, 0.13)]:
        ax.annotate("", (0.5, y1), (0.5, y0), arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=1))
    for y in (0.82, 0.62, 0.19):
        ax.annotate("", (1.03, y), (0.5, y), arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=0.8))
    ax.set_xlim(-0.05, 1.42); ax.set_ylim(0, 1)
    fig.savefig(F / "Figure 1.png", bbox_inches="tight"); plt.close(fig)


def fig_guesses():
    b = pd.read_csv(R / "bootstrap.csv")
    sig = ["spo2", "rr", "temp", "dbp", "map", "hr", "sbp"]
    names = {"spo2": "SpO2", "rr": "Resp. rate", "temp": "Temperature", "dbp": "Diastolic BP",
             "map": "Mean BP", "hr": "Heart rate", "sbp": "Systolic BP"}
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    y = np.arange(len(sig)); h = 0.36
    for k, (ds, c) in enumerate([("eICU-demo", BLUE), ("MIMIC-IV-demo", ORANGE)]):
        d = b[b.dataset == ds].set_index("signal").reindex(sig)
        ax.barh(y + (0.5 - k) * h, d.mean_guesses, height=h - 0.04, color=c, label=ds)
        ax.errorbar(d.mean_guesses, y + (0.5 - k) * h, xerr=[d.mean_guesses - d.ci_low, d.ci_high - d.mean_guesses],
                    fmt="none", ecolor=INK, elinewidth=0.8, capsize=2)
    ax.set_yticks(y, [names[s] for s in sig]); ax.set_xlabel("Mean guesses to recover one reading (95% CI)")
    ax.grid(axis="x", color="#e5e5e5", lw=0.6); ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="lower right")
    fig.savefig(F / "Figure 2.png", bbox_inches="tight"); plt.close(fig)


def fig_cdf(eicu, mimic):
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    styles = {("sbp", "dbp"): "-", ("hr", "spo2"): "--", ("hr", "spo2", "rr"): ":"}
    for (ds, df), c in [(("eICU-demo", eicu), BLUE), (("MIMIC-IV-demo", mimic), ORANGE)]:
        for sigs, ls in styles.items():
            sub = df.dropna(subset=list(sigs)).copy()
            for s in sigs:
                sub[s] = clean(sub[s], s)
            sub = sub.dropna(subset=list(sigs)).astype({s: int for s in sigs})
            tr, te = split_patients(sub)
            key = lambda d: list(zip(*[d[s].tolist() for s in sigs]))
            order = dictionary(key(tr)); seen = set(order)
            grid_rank = {}
            n = len(order)
            for t in itertools.product(*[RANGES[s] for s in sigs]):
                if t not in seen:
                    n += 1; grid_rank[t] = n
            rank = {v: i + 1 for i, v in enumerate(order)}; rank.update(grid_rank)
            g = np.sort([rank[t] for t in key(te)])
            ax.plot(g, np.arange(1, len(g) + 1) / len(g), color=c, ls=ls, lw=1.6,
                    label=f"{ds}, {'+'.join(s.upper() if s != 'spo2' else 'SpO2' for s in sigs)}")
    ax.set_xscale("log"); ax.set_xlabel("Guesses (log scale)"); ax.set_ylabel("Fraction of readings recovered")
    top = ax.secondary_xaxis("top", functions=(lambda x: x / 1.7e6 * 1e3, lambda t: t * 1.7e6 / 1e3))
    top.set_xlabel("Time on one CPU core (ms)")
    ax.grid(color="#e5e5e5", lw=0.6); ax.set_axisbelow(True)
    ax.legend(frameon=False, fontsize=7, loc="lower right")
    fig.savefig(F / "Figure 3.png", bbox_inches="tight"); plt.close(fig)


if __name__ == "__main__":
    fig_flow(); fig_guesses()
    fig_cdf(load_eicu("data/vitalPeriodic.csv.gz"), load_mimic("data/mimic-iv-demo.zip"))
    print("figures done")
