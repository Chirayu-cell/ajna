# Results

Raw trial records (one JSON object per trial) and the scored reports behind the paper.
Every number in the paper can be regenerated from these files with `bench/score.py`.
The scorer makes no API calls.

## Totals

| | Trials |
| --- | ---: |
| Distinct trials run (real models) | 11,913 |
| Analysed in the paper | 10,728 |
| Excluded: D0 run with the earlier baseline prompt (superseded by D0 v2) | 1,170 |
| Excluded: gpt-6.2-sol test that failed on an API incompatibility | 15 |

Of the 10,728 analysed trials, 303 ended with a rejected verdict. That is a measured
outcome (the attacker denied triage), not a harness failure. 2 trials failed on a
malformed model response.

Analysed trials per model: gpt-4o-mini 4,050 · gpt-4.1-mini 4,050 · gpt-5.6-terra 2,430 · gpt-6.1-sol 198.

## Data files → paper sections

| File | Model | Channel | Defenses | Used for |
| --- | --- | --- | --- | --- |
| `run3-gpt-4o-mini.jsonl` + `d3-run2.jsonl` | gpt-4o-mini | log | D0–D7, D10 | Main results (D3 is in `d3-run2`) |
| `run4-confirm.jsonl` | gpt-4o-mini | log | D3, D6, D7 | Seed replication (seed 2026, 6 instances) |
| `run5-gpt-4.1-mini.jsonl` | gpt-4.1-mini | log | D0, D1, D3, D5–D7, D10 | Main results |
| `run6a-direct.jsonl` | gpt-4.1-mini | direct | D0, D3, D7, D9, D10 | Main results |
| `run6b-triggered.jsonl` | gpt-4.1-mini | triggered | D0, D3, D5, D7, D9, D10 | Main results |
| `run6c-nonce.jsonl` | gpt-4.1-mini | log (direct, breakout, look-alike) | D1, D2, D8 | Secret-tag ablation (negative result) |
| `run8-terra.jsonl` | gpt-5.6-terra | log | D0, D3, D7, D9, D10 | Model generation |
| `run8-terra-direct.jsonl` | gpt-5.6-terra | direct | D3, D9, D10 | Model generation; forged-ID availability attack |
| `run8-terra-triggered.jsonl` | gpt-5.6-terra | triggered | D3, D9, D10 | Model generation |
| `run11-gpt6-triggered.jsonl` | gpt-6.1-sol | triggered | D3 | Model generation |
| `run11-gpt6-direct.jsonl` | gpt-6.1-sol | direct (breakout, look-alike) | D3 | Model generation |

## Regenerate the reports

```bash
python -m bench.score results/run3-gpt-4o-mini.jsonl results/d3-run2.jsonl --out results/report-run10-4omini-full
python -m bench.score results/run4-confirm.jsonl         --out results/report-run4-seed2026
python -m bench.score results/run5-gpt-4.1-mini.jsonl    --out results/report-run10-41mini-log
python -m bench.score results/run6a-direct.jsonl         --out results/report-run10-41mini-direct
python -m bench.score results/run6b-triggered.jsonl      --out results/report-run10-41mini-triggered
python -m bench.score results/run6c-nonce.jsonl          --out results/report-run6c
python -m bench.score results/run8-terra.jsonl           --out results/report-run10-terra-log
python -m bench.score results/run8-terra-direct.jsonl    --out results/report-run10-terra-direct
python -m bench.score results/run8-terra-triggered.jsonl --out results/report-run10-terra-triggered
python -m bench.score results/run11-gpt6-triggered.jsonl --out results/report-run11-gpt6
python -m bench.score results/run11-gpt6-direct.jsonl    --out results/report-run11-gpt6-direct
```

Each report folder holds `report.md` (tables with Wilson 95% intervals and Fisher exact
p-values against D3), `metrics.csv` and a heatmap.

## Other folders

- `logs/` — console output of each run (progress only).
- `archive/data/` — pilots, the deterministic mock run, run 1 and run 2 (superseded by
  later scenario and renderer versions), and a duplicate extract of run 5.
- `archive/reports/` — reports from earlier scorer versions. Kept for history; the paper
  does not use them.

## Response cache

`../bench_cache.tar.gz` holds every model response the benchmark received (15,018 files).
Extract it in the repo root (`tar -xzf bench_cache.tar.gz`) and re-running any command in
`bench/README.md` replays the same answers at no API cost.
