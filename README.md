# Vital Leak

Code, data and results for the paper *When Hashes Leak Vital Signs: A Systematic Study of Low-Entropy Leakage in IoMT Security Designs*.

## Contents

| Path | Content |
|---|---|
| `screen/` | Scopus record list (EID, DOI, title, year, source; 701 records), the keyword scoring script, the shortlist and the coding sheets of the screen (Section 4) |
| `vitalleak/` | The guessing attacks and the leakage checker |
| `designs/` | Short JSON descriptions of the studied designs, read by the checker (Section 8) |
| `cli.py` | Runs the checker on one or more design files |
| `run_attacks.py` | Guessing cost of single signals and records, metadata leak, hash rates (Sections 6 and 7) |
| `run_extra.py` | Unknown message encoding and patient-level bootstrap intervals |
| `run_labels_ids.py` | Diagnosis codes and patient identifiers on the MIMIC-IV demo |
| `make_figures.py` | Figures 1 to 3 |
| `run_revision.py` | Revision: patient-disjoint cohorts and counts, G on target readings, bootstrap intervals, 20 repeated splits, cross-database orders, joint versus summed guesswork |
| `run_timing.py` | Revision: end-to-end attacks on the confirmed designs (signature verification and decryption per guess), repeated runs |
| `run_fixes.py` | Revision: controlled test of the design rules with a negative control |
| `run_freq.py`, `run_meta.py` | Revision: frequency analysis over 20 splits; metadata leakage with intervals and a negative control |
| `run_all_revision.sh` | Runs all revision experiments (about 25 minutes on one core) |
| `MANIFEST.md` | Reproducibility manifest |
| `results/` | All results reported in the paper (`results/revision/` for the revised version) |
| `checklist.md` | Checklist for authors and reviewers |
| `data/` | Download instructions for the eICU-CRD demo and the MIMIC-IV clinical database demo |

## Reproducing the results

Requirements: Python 3.10 or later with pandas, numpy and matplotlib.

```
pip install pandas numpy matplotlib pytest
python -m pytest -q tests
python cli.py                                   # checker on all designs
python run_attacks.py --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip --out results
python run_extra.py   --eicu data/vitalPeriodic.csv.gz --mimic data/mimic-iv-demo.zip --out results
python run_labels_ids.py data/mimic-iv-demo.zip results
python make_figures.py
```

`results/gpu.csv` lists the published GPU hash rates used for the time estimates, with their sources.

## Scopus records

The search was run on Scopus on 18 November 2026 with the query given in Section 4.1 of the paper. `screen/scopus-records.csv` lists the bibliographic data of the 701 records. Abstracts are not redistributed; to rerun `screen/screen.py`, export the same query from Scopus with abstracts as `scopus.csv`.

## Data

Both databases are open PhysioNet demos (see `data/README.md` for where to save them) released under the Open Data Commons Open Database License (ODbL) v1.0, with de-identified records:

- Johnson, A., Pollard, T., Badawi, O., Raffa, J. eICU Collaborative Research Database Demo (version 2.0.1). PhysioNet (2021). https://doi.org/10.13026/4mxk-na84
- Johnson, A., Bulgarelli, L., Pollard, T., Horng, S., Celi, L. A., Mark, R. MIMIC-IV Clinical Database Demo (version 2.2). PhysioNet (2023). https://doi.org/10.13026/dp1f-ex47

Please cite the databases and PhysioNet when using them.

## License

Code: MIT (see `LICENSE`).
