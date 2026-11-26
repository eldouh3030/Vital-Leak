"""Guessing attacks against exposed functions of vital-sign data.

All attacks follow one setting: the attacker knows the design (encoding,
hash, key derivation) and has auxiliary data from other patients. Patients
are split so that the dictionary never contains the victim's readings.
"""
from __future__ import annotations

import hashlib
import math
import time
from collections import Counter

import numpy as np
import pandas as pd


# ---------- entropy measures ----------

def entropies(values) -> dict:
    """Shannon, min-entropy and guessing entropy (Massey) of a sample."""
    c = Counter(values)
    n = sum(c.values())
    p = np.array(sorted((v / n for v in c.values()), reverse=True))
    g = float(np.sum(p * np.arange(1, len(p) + 1)))
    return {
        "support": len(p),
        "shannon_bits": float(-np.sum(p * np.log2(p))),
        "min_entropy_bits": float(-math.log2(p[0])),
        "guesswork": g,
        "guesswork_bits": math.log2(g),
    }


# ---------- dictionary built from auxiliary patients ----------

def dictionary(train_values, full_range=None) -> list:
    """Candidates ordered by frequency; unseen values of the full range follow."""
    order = [v for v, _ in Counter(train_values).most_common()]
    if full_range is not None:
        seen = set(order)
        order += [v for v in full_range if v not in seen]
    return order


def guesses_needed(test_values, order) -> np.ndarray:
    rank = {v: i + 1 for i, v in enumerate(order)}
    miss = len(order) + 1
    return np.array([rank.get(v, miss) for v in test_values])


def summarize(g: np.ndarray, space: int) -> dict:
    return {
        "n": int(len(g)),
        "recovered": float(np.mean(g <= space)),
        "mean_guesses": float(np.mean(g)),
        "median_guesses": float(np.median(g)),
        "p95_guesses": float(np.percentile(g, 95)),
        "within_10": float(np.mean(g <= 10)),
        "within_100": float(np.mean(g <= 100)),
    }


# ---------- stream attack: previous reading as prior ----------

def stream_order(prev, full_range):
    """Candidates sorted by distance from the previous recovered reading."""
    return sorted(full_range, key=lambda v: (abs(v - prev), v))


def stream_guesses(series, full_range, first_order) -> np.ndarray:
    """Rank of each reading when candidates are ordered by distance to the previous one."""
    v = np.asarray(series, dtype=float)
    if len(v) == 0:
        return np.array([])
    R = np.asarray(list(full_range), dtype=float)
    first = first_order.index(series[0]) + 1 if series[0] in first_order else len(first_order) + 1
    prev, cur = v[:-1, None], v[1:, None]
    d = np.abs(cur - prev)
    dist = np.abs(R[None, :] - prev)
    eps = 1e-9
    rank = (dist < d - eps).sum(1) + ((np.abs(dist - d) <= eps) & (R[None, :] < cur - eps)).sum(1) + 1
    return np.concatenate([[first], rank])


# ---------- real hashing run ----------

def encode(values, fmt="{}") -> bytes:
    return fmt.format(*values).encode()


def hash_attack(target_digest: bytes, candidates, fmt="{}", algo="sha256"):
    """Return (guesses, seconds, recovered value) for one exposed digest."""
    t0 = time.perf_counter()
    for i, c in enumerate(candidates, 1):
        if hashlib.new(algo, encode(c if isinstance(c, tuple) else (c,), fmt)).digest() == target_digest:
            return i, time.perf_counter() - t0, c
    return None, time.perf_counter() - t0, None


def hash_rate(algo="sha256", n=200_000) -> float:
    t0 = time.perf_counter()
    for i in range(n):
        hashlib.new(algo, b"%d,%d" % (i, i)).digest()
    return n / (time.perf_counter() - t0)


# ---------- equality leakage: frequency analysis on deterministic tags ----------

def frequency_attack(test_values, aux_values) -> float:
    """Match tag frequencies to auxiliary value frequencies; return accuracy."""
    tags = Counter(test_values)            # observer sees tags with these counts
    tag_rank = [v for v, _ in tags.most_common()]
    aux_rank = [v for v, _ in Counter(aux_values).most_common()]
    guess = {t: (aux_rank[i] if i < len(aux_rank) else None) for i, t in enumerate(tag_rank)}
    hits = sum(tags[t] for t in tag_rank if guess[t] == t)
    return hits / sum(tags.values())


def split_patients(df: pd.DataFrame, col="patient", test_frac=0.3, seed=7):
    ids = df[col].drop_duplicates().sample(frac=1, random_state=seed).tolist()
    k = max(1, int(len(ids) * test_frac))
    test = set(ids[:k])
    return df[~df[col].isin(test)], df[df[col].isin(test)]
