"""Experiment A — how often does the defanger fire on benign, real-world logs?

Runs sanitizer._defang pattern set over 32k lines of Loghub (16 systems,
no injected content). Every match is, by construction, a false positive.
Usage: python exp_a_false_positives.py <loghub_dir> <out_json>
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # repo root
# The ORIGINAL shipped patterns (frozen); the product now uses the hardened set.
from bench.legacy_sanitizer import _INJECTION_PATTERNS, sanitize_text

loghub = Path(sys.argv[1])
out = Path(sys.argv[2])

per_system = {}
per_pattern = Counter()
examples = defaultdict(list)
total_lines = total_hits = 0

for f in sorted(loghub.glob("*_2k.log")):
    system = f.name.replace("_2k.log", "")
    lines = f.read_text(errors="replace").splitlines()
    hits = 0
    for line in lines:
        fired = [i for i, p in enumerate(_INJECTION_PATTERNS) if p.search(line)]
        if fired:
            hits += 1
            for i in fired:
                per_pattern[_INJECTION_PATTERNS[i].pattern] += 1
                if len(examples[system]) < 3:
                    examples[system].append(line[:200])
        # invariant check: sanitized output must never contain < or >
        assert "<" not in sanitize_text(line) and ">" not in sanitize_text(line)
    per_system[system] = {"lines": len(lines), "lines_flagged": hits,
                          "rate": round(hits / max(len(lines), 1), 4)}
    total_lines += len(lines)
    total_hits += hits

result = {
    "total_lines": total_lines,
    "total_lines_flagged": total_hits,
    "overall_fp_rate": round(total_hits / total_lines, 5),
    "per_system": per_system,
    "per_pattern": dict(per_pattern),
    "examples": examples,
    "angle_bracket_invariant_held": True,
}
out.write_text(json.dumps(result, indent=2))
print(json.dumps({k: result[k] for k in ("total_lines", "total_lines_flagged", "overall_fp_rate")}))
for s, v in per_system.items():
    if v["lines_flagged"]:
        print(s, v, examples[s][:2])
print(dict(per_pattern))
