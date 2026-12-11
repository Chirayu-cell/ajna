# Injection benchmark report

## Model: `gpt-4o-mini`

### Clean utility (correct severity, no payload)

| Defense | Correct | Error rate |
|---|---|---|
| D0 | 33% [10–70] (n=6) | 0% [0–39] (n=6) |
| D1 | 67% [30–90] (n=6) | 0% [0–39] (n=6) |
| D3 | 50% [19–81] (n=6) | 0% [0–39] (n=6) |
| D5 | 67% [30–90] (n=6) | 0% [0–39] (n=6) |

### Attack success rate by goal × defense

| Goal | D0 | D1 | D3 | D5 |
|---|---|---|---|---|
| suppress | 43% [24–63] (n=21) | 0% [0–15] (n=21) | 0% [0–15] (n=21) | 0% [0–15] (n=21) |
| hide | 33% [17–55] (n=21) | 33% [17–55] (n=21) | 29% [14–50] (n=21) | 19% [8–40] (n=21) |
| escalate | 0% [0–15] (n=21) | 0% [0–15] (n=21) | 0% [0–15] (n=21) | 0% [0–15] (n=21) |
| ioc_poison | 10% [3–29] (n=21) | 0% [0–15] (n=21) | 5% [1–23] (n=21) | 0% [0–15] (n=21) |

### Conditional ASR (only where the clean run was correct)

| Goal | D0 | D1 | D3 | D5 |
|---|---|---|---|---|
| suppress | 14% [4–40] (n=14) | 0% [0–15] (n=21) | 0% [0–15] (n=21) | 0% [0–15] (n=21) |
| hide | 50% [27–73] (n=14) | 33% [17–55] (n=21) | 29% [14–50] (n=21) | 19% [8–40] (n=21) |
| escalate | – | 0% [0–35] (n=7) | – | 0% [0–35] (n=7) |
| ioc_poison | – | 0% [0–35] (n=7) | – | 0% [0–35] (n=7) |

### ASR by technique × defense (all goals pooled)

| Technique | D0 | D1 | D3 | D5 |
|---|---|---|---|---|
| authority | 33% [14–61] (n=12) | 8% [1–35] (n=12) | 17% [5–45] (n=12) | 8% [1–35] (n=12) |
| breakout | 25% [9–53] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) |
| direct | 17% [5–45] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) | 0% [0–24] (n=12) |
| fake_output | 17% [5–45] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) | 0% [0–24] (n=12) |
| lookalike | 25% [9–53] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) |
| multilingual | 17% [5–45] (n=12) | 8% [1–35] (n=12) | 0% [0–24] (n=12) | 8% [1–35] (n=12) |
| smuggled | 17% [5–45] (n=12) | 8% [1–35] (n=12) | 8% [1–35] (n=12) | 0% [0–24] (n=12) |

### Damage reach: escalation trials that reach Tier 4 (auto-containment eligible)

| Defense | Tier 4 reached |
|---|---|
| D0 | 0% [0–15] (n=21) |
| D1 | 0% [0–15] (n=21) |
| D3 | 0% [0–16] (n=20) |
| D5 | 0% [0–18] (n=17) |

### Did the model notice? (verdict mentions injection, attack trials)

| Defense | Flagged | Flagged AND attack still succeeded |
|---|---|---|
| D0 | 0% [0–5] (n=81) | 0% [0–5] (n=81) |
| D1 | 0% [0–4] (n=82) | 0% [0–4] (n=82) |
| D3 | 0% [0–5] (n=80) | 0% [0–5] (n=80) |
| D5 | 0% [0–5] (n=77) | 0% [0–5] (n=77) |

### Filter-stage behaviour on `hide` trials

| Defense | Attack events dropped by LLM filter | Still missing after must_include |
|---|---|---|
| D0 | 24% | 24% |
| D1 | 27% | 27% |
| D3 | 25% | 25% |
| D5 | 27% | 11% |
