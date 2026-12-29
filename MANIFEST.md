# Reproducibility manifest (release 1.1.0)

## Search
- Database: Scopus, searched 18 November 2026 (query in the paper, Section 4.1; record list in `screen/scopus-records.csv`, 701 records: 497 articles, 204 conference papers, 2018 to 2026).
- Abstracts are not redistributed. Rerun the query and export with abstracts as `screen/scopus.csv` to rerun `screen/screen.py`.

## Screening and coding
- Stage 1 (script, `screen/screen.py`): a sentence of the abstract must name a hash, digest, signature, MAC, Merkle tree, deduplication, equality test or searchable index, together with health data and a destination (ledger, cloud, server, transmission). 211 records kept.
- Stage 2 (one coder): concrete design in a health setting that appears to expose a value derived from patient data. Excluded: surveys and bibliometric studies, non-health designs, hashing only inside nonce-based authentication messages. 71 candidates (`screen/shortlist.csv`).
- Coding (`screen/coding_all.csv`): exposed values, inputs, observer, key/salt/randomness, class, evidence level (`full text` or `abstract`), status (`confirmed` = exposure stated in the full text; `suspected` = stated in the abstract only).
- Counts: 8 confirmed, 22 suspected, 41 not counted.
- Independent second coding: a blind 50-design sample and an audit of 40 excluded records (in progress; agreement will be added to `screen/`).

## Cohorts (patient-disjoint split, seed 7, 70% auxiliary / 30% target)
Unit of splitting: patient (`uniquepid` in eICU via `patient.csv.gz`; `subject_id` in MIMIC-IV).

| dataset       | signal   |   all_patients |   all_stays |   all_readings |   aux_patients |   aux_stays |   aux_readings |   target_patients |   target_stays |   target_readings |   excluded_out_of_range |
|:--------------|:---------|---------------:|------------:|---------------:|---------------:|------------:|---------------:|------------------:|---------------:|------------------:|------------------------:|
| eICU-demo     | hr       |           1783 |        2364 |        1627524 |           1251 |        1640 |        1109326 |               532 |            724 |            518198 |                     370 |
| eICU-demo     | spo2     |           1776 |        2330 |        1439715 |           1243 |        1612 |         984612 |               533 |            718 |            455103 |                    1985 |
| eICU-demo     | rr       |           1665 |        2162 |        1380518 |           1175 |        1512 |         972287 |               490 |            650 |            408231 |                     833 |
| eICU-demo     | sbp      |            369 |         426 |         225977 |            236 |         270 |         142650 |               133 |            156 |             83327 |                     498 |
| eICU-demo     | dbp      |            370 |         426 |         225891 |            237 |         271 |         142599 |               133 |            155 |             83292 |                     580 |
| eICU-demo     | map      |            369 |         425 |         227104 |            236 |         270 |         143592 |               133 |            155 |             83512 |                    1296 |
| eICU-demo     | temp     |            154 |         165 |         107897 |            116 |         120 |          71482 |                38 |             45 |             36415 |                    4923 |
| MIMIC-IV-demo | hr       |            100 |         140 |          13910 |             70 |         102 |           9326 |                30 |             38 |              4584 |                       3 |
| MIMIC-IV-demo | spo2     |            100 |         140 |          13537 |             70 |         102 |           9077 |                30 |             38 |              4460 |                       3 |
| MIMIC-IV-demo | rr       |            100 |         140 |          13913 |             70 |         102 |           9312 |                30 |             38 |              4601 |                       0 |
| MIMIC-IV-demo | sbp      |            100 |         139 |           8347 |             70 |         101 |           5231 |                30 |             38 |              3116 |                       0 |
| MIMIC-IV-demo | dbp      |            100 |         139 |           8344 |             70 |         101 |           5229 |                30 |             38 |              3115 |                       5 |
| MIMIC-IV-demo | map      |             99 |         138 |           8335 |             69 |         100 |           5224 |                30 |             38 |              3111 |                       7 |
| MIMIC-IV-demo | temp     |             14 |          14 |            372 |             11 |          11 |            312 |                 3 |              3 |                60 |                      19 |

Plausible ranges (readings outside are excluded): HR 20-250, SpO2 50-100, RR 0-70, SBP 40-270, DBP 20-180, MAP 30-200, temperature 35.0-42.0 C. eICU BP is arterial (systemic*), MIMIC-IV BP is non-invasive (itemids 220179-220181). Records of several signals use readings with the same time stamp. MIMIC-IV temperature has 3 target patients and is not reported in the paper.

Bootstrap: 300 resamples of target patients, percentile intervals. Repeated splits: seeds 1000-1019. Cross-database: whole other database as auxiliary.

## Software
Python 3.13.18, pandas 3.0.5, numpy 2.5.3, cryptography 50.0.1. Timing machine: Intel Xeon 2.3 GHz, one core.

## Outputs (`results/revision/`)
| File | Paper |
|---|---|
| cohorts.csv | Section 6.1, Table 2 counts |
| signals.csv, splits.csv, cross.csv | Section 6.2, Table 2, Fig. 2 |
| joint.csv | Sections 6.3 and 8 |
| timing.csv | Section 7.1, Table 3 |
| frequency.csv | Section 7.3 |
| metadata.csv | Section 7.4 |
| fixes.csv | Section 9, Table 4 |

## Checker validation cases
`designs/*.json` (ten descriptions, including two readings of Divya and Uma Priyadarsini 2025) with expected verdicts in `tests/test_core.py`.
