"""Static low-entropy leakage checker for IoMT security designs.

A design is described by the data fields it handles and by the values it
exposes to some observer (a ledger, a cloud server, the network). For each
exposed value the checker asks one question: can the observer recompute it
from a guess of the data? If yes, the value is a public verifier and the
cost of recovering the data equals the guesswork of its data inputs.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # yaml is optional, json works without it
    yaml = None

# Leakage classes used in the paper.
CLASSES = {
    "C1": "Unkeyed digest of the data",
    "C2": "Signature over the plaintext with a public verification key",
    "C3": "Key derived from the message",
    "C4": "Deterministic tag or equality test",
    "C5": "Hashed identifier",
    "C6": "Metadata (length, type byte, timing)",
}

RULES = {
    "R1": "Never expose an unkeyed function of low-entropy data; use a keyed MAC or a hiding commitment.",
    "R2": "Sign the ciphertext, or encrypt the signature together with the data.",
    "R3": "Derive keys from secrets, never from the message alone.",
    "R4": "Pad lengths and encrypt type or mode bytes; do not let timing follow the data.",
    "R5": "Pseudonymise identifiers with a keyed function held by the data owner.",
    "R6": "Randomise tags, or state the equality leakage and bound it.",
}

OP_CLASS = {"hash": "C1", "merkle": "C1", "sign": "C2", "kdf_key": "C3",
            "det_tag": "C4", "equality_test": "C4", "meta": "C6"}
CLASS_RULE = {"C1": "R1", "C2": "R2", "C3": "R3", "C4": "R6", "C5": "R5", "C6": "R4"}

# 2^40 SHA-256 evaluations take about 52 s on one RTX 4090 (21.2e9 hashes/s, hashcat
# 6.2.6) and about 4 days on one CPU core in Python (3.2e6 hashes/s, this study).
PRACTICAL_BITS = 40
# 128 bits is the usual target security level for symmetric primitives.
SECURITY_BITS = 128


@dataclass
class Field:
    name: str
    kind: str                    # int, float, enum, id, text, blob
    size: float | None = None    # number of plausible values
    bits: float | None = None    # guesswork in bits, if measured on data
    identifier: bool = False
    derived_from: list[str] = field(default_factory=list)  # e.g. MAP from SBP and DBP

    def guess_bits(self) -> float:
        if self.bits is not None:
            return float(self.bits)
        if self.size is not None:
            return math.log2(max(self.size, 1))
        if self.kind in ("text", "blob"):
            return float("inf")
        return float("nan")             # unknown: reported as UNKNOWN, never SAFE


@dataclass
class Exposure:
    id: str
    op: str
    inputs: list[str]
    observer: str
    key: str | None = None          # none, public, secret
    salt: str | None = None         # none, public, secret
    nonce_bits: int = 0             # hidden randomness mixed into the value
    verify_key: str = "public"      # for signatures
    ciphertext_seen: bool = True    # for kdf_key
    over: str = "plaintext"          # for sign and hash: plaintext or ciphertext
    depends_on: list[str] = field(default_factory=list)  # for meta
    note: str = ""


@dataclass
class Finding:
    exposure: str
    cls: str
    rule: str
    verdict: str
    bits: float
    reason: str


def _blocked(e: Exposure) -> str | None:
    """Return a reason if the observer cannot recompute the value."""
    if e.op == "meta":
        return None
    if e.key == "secret":
        return "keyed with a secret the observer does not hold"
    if e.salt == "secret":
        return "secret salt acts as a key"
    if e.nonce_bits >= SECURITY_BITS:
        return f"{e.nonce_bits}-bit hidden randomness"
    if e.over == "ciphertext":
        return "computed over a randomized ciphertext"
    if e.op == "sign" and e.verify_key != "public":
        return "verification key not available to the observer"
    if e.op == "kdf_key" and not e.ciphertext_seen:
        return "observer never sees data encrypted under the derived key"
    return None


def input_bits(data_in, joint: dict) -> tuple[float, str]:
    """Guesswork of the joint input in bits, and how it was obtained.

    A measured joint value (design["joint_bits"], keyed by the sorted field
    names joined with '+') is used when available. Otherwise fields derived
    from other inputs add nothing, and the per-field bits are summed; this sum
    assumes independent inputs and is labelled as an estimate."""
    names = [f.name for f in data_in]
    key = "+".join(sorted(names))
    if key in joint:
        return float(joint[key]), "measured joint guesswork"
    free = [f for f in data_in if not (f.derived_from and set(f.derived_from) <= set(names))]
    bits = sum(f.guess_bits() for f in free)
    if len(free) <= 1:
        how = "single field"
    elif all(f.bits is None for f in free):
        how = "plausible-range bound, valid for correlated inputs"
    else:
        how = "sum of measured per-field bits, assumes independence"
    return bits, how


def check(design: dict) -> list[Finding]:
    fields = {k: Field(name=k, **v) for k, v in design["fields"].items()}
    joint = {"+".join(sorted(k.split("+"))): v for k, v in design.get("joint_bits", {}).items()}
    out: list[Finding] = []
    for raw in design["exposures"]:
        e = Exposure(**raw)
        data_in = [fields[i] for i in e.inputs if i in fields]
        cls = OP_CLASS.get(e.op, "C1")
        if data_in and all(f.identifier for f in data_in) and cls == "C1":
            cls = "C5"
        rule = CLASS_RULE[cls]

        if e.op == "meta":
            bits = sum(fields[d].guess_bits() for d in e.depends_on if d in fields)
            out.append(Finding(e.id, cls, rule, "LEAK",
                               bits, f"{e.note or 'metadata'} follows {', '.join(e.depends_on)}"))
            continue

        why = _blocked(e)
        bits, how = input_bits(data_in, joint)
        bits += e.nonce_bits if e.nonce_bits < SECURITY_BITS else 0
        if why:
            if e.op in ("det_tag", "equality_test"):
                out.append(Finding(e.id, "C4", "R6", "EQUALITY", bits,
                                   f"{why}; equal inputs still give equal tags"))
            else:
                out.append(Finding(e.id, cls, rule, "SAFE", bits, why))
            continue
        if e.op in ("det_tag", "equality_test") and e.key == "public":
            cls, rule = "C4", "R6"
        if math.isnan(bits):
            out.append(Finding(e.id, cls, rule, "UNKNOWN", bits,
                               "guesswork of an input is unknown; the value is a public verifier"))
            continue
        if e.op in ("det_tag", "equality_test") and not bits < PRACTICAL_BITS:
            # Unkeyed deterministic tag over a hard-to-guess input: guessing fails,
            # but equal inputs still give equal tags, so records can be linked.
            out.append(Finding(e.id, "C4", "R6", "EQUALITY", bits,
                               f"observer '{e.observer}' cannot guess {', '.join(e.inputs)}, "
                               "but equal inputs give equal tags (linkage)"))
            continue
        if bits < PRACTICAL_BITS:
            verdict = "LEAK"
        elif bits < SECURITY_BITS:
            verdict = "WEAK"
        else:
            verdict = "SAFE"
        salt_note = " (public salt stops tables, not guessing)" if e.salt == "public" else ""
        sig_note = ""
        if e.op == "sign":
            sig_note = "; one signature verification per guess (RSA PKCS#1 v1.5 also reveals the digest)"
        out.append(Finding(e.id, cls, rule, verdict, bits,
                           f"observer '{e.observer}' can test guesses of {', '.join(e.inputs)} "
                           f"[{how}]{salt_note}{sig_note}"))
    return out


def load(path: str | Path) -> dict:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix in (".yml", ".yaml"):
        if yaml is None:
            raise RuntimeError("install pyyaml to read yaml files")
        return yaml.safe_load(text)
    return json.loads(text)


def report(design: dict, findings: list[Finding]) -> str:
    lines = [f"{design.get('name', 'design')}  [{design.get('ref', '')}]"]
    for f in findings:
        b = "inf" if math.isinf(f.bits) else ("?" if math.isnan(f.bits) else f"{f.bits:.1f}")
        lines.append(f"  {f.exposure:<4} {f.cls}  {f.verdict:<8} {b:>6} bits  {f.rule}  {f.reason}")
    verdicts = {f.verdict for f in findings}
    if "LEAK" in verdicts or "EQUALITY" in verdicts:
        res = "LEAKS"
    elif verdicts & {"WEAK", "UNKNOWN"}:
        res = "NOT SHOWN SAFE"
    else:
        res = "no public verifier found under the stated assumptions"
    lines.append("  result: " + res)
    return "\n".join(lines)
