#!/bin/sh
# Reproduces every revision result (about 25 minutes on one core).
set -e
E=data/vitalPeriodic.csv.gz; M=data/mimic-iv-demo.zip; O=results/revision
python3 run_revision.py --eicu $E --mimic $M --out $O
python3 run_freq.py $E $M $O/frequency.csv
python3 run_meta.py $E $M $O/metadata.csv
python3 run_fixes.py --eicu $E --out $O
python3 run_timing.py --eicu $E --mimic $M --out $O
python run_timing_extra.py --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip --out results/revision
