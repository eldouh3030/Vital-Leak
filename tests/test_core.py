import glob, hashlib
from vitalleak.checker import load, check
from vitalleak.attacks import entropies, dictionary, guesses_needed, hash_attack, frequency_attack

def verdicts(name):
    return {f.exposure: f.verdict for f in check(load(f"designs/{name}.json"))}

def test_known_leaks():
    assert verdicts("xu2026")["E1"] == "LEAK"
    assert verdicts("hbw2026")["E1"] == "LEAK"
    assert verdicts("khadidos2022")["E1"] == "LEAK"
    assert verdicts("automatika2025")["E1"] == "LEAK"
    assert verdicts("wcmc2021") == {"E1": "LEAK", "E2": "SAFE"}

def test_mitigations():
    assert verdicts("access2025")["E1"] == "SAFE"
    assert verdicts("caot-fix")["E2"] == "SAFE"
    assert verdicts("caot-v1")["E1"] == "LEAK"

def test_public_salt_does_not_help():
    d = load("designs/xu2026.json"); d["exposures"][0]["salt"] = "public"
    assert check(d)[0].verdict == "LEAK"

def test_entropy_uniform():
    e = entropies(list(range(8)) * 10)
    assert abs(e["shannon_bits"] - 3) < 1e-9 and abs(e["guesswork"] - 4.5) < 1e-9

def test_dictionary_and_hash():
    order = dictionary([72, 72, 80], full_range=range(30, 221))
    assert guesses_needed([72, 80, 31], order).tolist()[:2] == [1, 2]
    d = hashlib.sha256(b"118,77").digest()
    cands = [(s, t) for s in range(60, 250) for t in range(30, 160)]
    g, _, v = hash_attack(d, cands, fmt="{},{}")
    assert v == (118, 77) and g is not None

def test_frequency_attack():
    assert frequency_attack([1, 1, 1, 2, 2, 3], [1, 1, 2, 3]) >= 0.5
