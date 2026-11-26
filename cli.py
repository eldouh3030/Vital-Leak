import sys, glob
from vitalleak.checker import load, check, report
paths = sys.argv[1:] or sorted(glob.glob("designs/*.json"))
for p in paths:
    d = load(p); print(report(d, check(d))); print()
