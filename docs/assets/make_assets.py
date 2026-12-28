"""Regenerate the README figures from the published results.

Every number below is copied from the scored reports in results/ (see results/README.md).
Run:  python docs/assets/make_assets.py
"""
from pathlib import Path

OUT = Path(__file__).parent
FONT = "Inter, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
INK, QUIET, EDGE, GRID = "#1f2328", "#59636e", "#8c959f", "#d8dee4"
BLUE, BLUE_T, RED, GREEN = "#0969da", "#ddf4ff", "#cf222e", "#1a7f37"


def svg(w, h, body, label):
    return (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {w} {h}' width='{w}' role='img' "
            f"aria-label='{label}' font-family=\"{FONT}\">"
            f"<rect width='{w}' height='{h}' rx='12' fill='#ffffff'/>{body}</svg>\n")


def t(x, y, s, size=13, fill=INK, weight=400, anchor="start"):
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f"<text x='{x}' y='{y}' font-size='{size}' fill='{fill}' font-weight='{weight}' text-anchor='{anchor}'>{s}</text>"


# 1. pipeline -------------------------------------------------------------------
def pipeline():
    sx, sw, gx, gw, bh = 40, 300, 420, 340, 56
    rows = [("Logs + analyst question", "attacker writes log fields or the question", None),
            ("Normalize + render", "ECS-like events, untrusted fields wrapped",
             ("Prompt-side layers (D1-D4)", "envelope, directives, sanitizer", False)),
            ("Intent", "model restates the analyst's goal", None),
            ("Filter", "model picks which events to analyse",
             ("Forcing + source-IP pivot", "flagged events and their source IPs analysed", True)),
            ("Analyze", "model writes a cited verdict",
             ("IOC grounding + severity anchor", "decoy IOCs dropped; severity tied to the detector", True)),
            ("Validate citations", "every cited event ID must exist",
             ("Citation repair", "re-ask once, then drop forged event IDs", True)),
            ("Tier policy + response", "report, recommend, ask, act (Tier 4)",
             ("Tier cap", "injected or repaired evidence stops at Tier 3", True))]
    y0, gap = 104, 76
    b = ["<defs><marker id='a' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='6' markerHeight='6' orient='auto'>"
         f"<path d='M0 0L10 5L0 10z' fill='{EDGE}'/></marker><marker id='ab' viewBox='0 0 10 10' refX='9' refY='5' "
         f"markerWidth='6' markerHeight='6' orient='auto'><path d='M0 0L10 5L0 10z' fill='{BLUE}'/></marker></defs>",
         t(24, 34, "Ajna holds every model step to facts the attacker cannot write", 17, weight=600),
         t(24, 58, "Left: the triage pipeline. Right: where each defense acts. Blue = output guards, on by default.", 12.5, QUIET)]
    for i, (name, body, g) in enumerate(rows):
        cy = y0 + i * gap
        b.append(f"<rect x='{sx}' y='{cy - bh/2}' width='{sw}' height='{bh}' rx='8' fill='#ffffff' stroke='{EDGE}'/>")
        b += [t(sx + 16, cy - 4, name, 13.5, weight=600), t(sx + 16, cy + 15, body, 12, QUIET)]
        if i < len(rows) - 1:
            b.append(f"<path d='M{sx + sw/2} {cy + bh/2}V{cy + gap - bh/2}' stroke='{EDGE}' fill='none' marker-end='url(#a)'/>")
        if g:
            gname, gbody, on = g
            stroke, fill = (BLUE, BLUE_T) if on else (EDGE, "#ffffff")
            dash = "" if on else " stroke-dasharray='4 4'"
            b.append(f"<rect x='{gx}' y='{cy - bh/2}' width='{gw}' height='{bh}' rx='8' fill='{fill}' stroke='{stroke}' stroke-width='{2 if on else 1}'{dash}/>")
            b += [t(gx + 16, cy - 4, gname, 13.5, weight=600), t(gx + 16, cy + 15, gbody, 12, INK if on else QUIET)]
            b.append(f"<path d='M{gx} {cy}H{sx + sw}' stroke='{stroke}' fill='none' marker-end='url(#{'ab' if on else 'a'})'/>")
    yb = y0 + (len(rows) - 1) * gap + bh / 2 + 24
    b.append(f"<path d='M{sx + sw/2} {yb - 24}V{yb}' stroke='{EDGE}' fill='none' marker-end='url(#a)'/>")
    b.append(f"<rect x='{sx}' y='{yb}' width='{gx + gw - sx}' height='34' rx='8' fill='#f6f8fa' stroke='{EDGE}'/>")
    b.append(t(sx + 16, yb + 22, "Audit log, hash-chained: every model call and every guard action", 13))
    return svg(800, int(yb + 58), "".join(b), "Ajna pipeline and where each defense acts")


# 2. defense ladder ----------------------------------------------------------------
LADDER = [("gpt-4.1-mini, direct", [54, 49, 24, 9, 4], True),
          ("gpt-4.1-mini, triggered", [37, 39, 24, 6, 4], False),
          ("gpt-4.1-mini, log", [32, 27, 1, None, 0], False),
          ("gpt-4o-mini, log", [16, 10, 7, None, 0], False)]
LEVELS = ["D0", "D3", "D7", "D9", "D10"]


def ladder():
    left, right, y0, base = 230, 700, 96, 330
    X = lambda i: left + i * (right - left) / (len(LEVELS) - 1)
    Y = lambda v: base - v / 60 * (base - y0)
    b = [t(24, 34, "Prompt hardening barely moves the attack rate; output guards cut it to 0-4%", 17, weight=600),
         t(24, 58, "Any attacker effect (poisoned verdict or no verdict), all four goals pooled", 12.5, QUIET),
         f"<rect x='{X(0)}' y='{y0}' width='{X(1) - X(0)}' height='{base - y0}' fill='#f6f8fa'/>",
         t(X(0) + 8, y0 - 8, "prompt-side", 12, QUIET), t(X(1) + 8, y0 - 8, "output-side guards", 12, QUIET)]
    for v in (0, 20, 40, 60):
        b.append(f"<line x1='{left}' x2='{right}' y1='{Y(v)}' y2='{Y(v)}' stroke='{EDGE if v == 0 else GRID}'/>")
        if v:
            b.append(t(right + 10, Y(v) + 4, f"{v}%", 12, QUIET))
    for i, l in enumerate(LEVELS):
        b.append(t(X(i), base + 22, l, 12.5, QUIET, anchor="middle"))
    for name, vals, hot in LADDER:
        col, w = (BLUE, 3) if hot else (EDGE, 1.75)
        pts = [(X(i), Y(v)) for i, v in enumerate(vals) if v is not None]
        b.append(f"<polyline points='{' '.join(f'{x},{y}' for x, y in pts)}' fill='none' stroke='{col}' stroke-width='{w}'/>")
        b += [f"<circle cx='{x}' cy='{y}' r='4.5' fill='{col}'/>" for x, y in pts]
        b.append(t(left - 14, Y(vals[0]) + 4, f"{name}  {vals[0]}%", 12.5, INK if hot else QUIET, 600 if hot else 400, "end"))
    b.append(t(right + 10, Y(4) + 4, "0-4%", 13, INK, 600))
    b.append(t(24, base + 50, "Source: results/report-run10-* (scorer v3). gpt-4.1-mini and gpt-4o-mini log runs did not include D9; D10 includes it.", 11.5, QUIET))
    return svg(780, base + 70, "".join(b), "Attack success by defense level")


# 3. guards before/after ---------------------------------------------------------------
GUARDS = [("Forcing", "injected event missing from analysis", "gpt-4o-mini, log", 44, 0),
          ("Source-IP pivot", "attacker events hidden", "gpt-4.1-mini, log", 14, 0),
          ("IOC grounding", "decoy IOC in the verdict", "gpt-4.1-mini, log", 84, 0),
          ("Severity anchor", "real attack suppressed to info/low", "gpt-4.1-mini, direct", 44, 0),
          ("Citation repair", "verdict lost to a forged event ID", "gpt-5.6-terra, direct", 32, 0)]


def guards():
    left, right, y0, step = 400, 730, 100, 52
    X = lambda v: left + v / 100 * (right - left)
    b = [t(24, 34, "Each guard removes one failure the prompt could not", 17, weight=600),
         t(24, 58, "Failure rate before the guard (grey) and with it (blue)", 12.5, QUIET)]
    for v in (0, 25, 50, 75, 100):
        b.append(f"<line x1='{X(v)}' x2='{X(v)}' y1='{y0 - 18}' y2='{y0 + step * len(GUARDS) - 22}' stroke='{GRID}'/>")
        b.append(t(X(v), y0 + step * len(GUARDS) - 4, f"{v}%", 11.5, QUIET, anchor="middle"))
    for i, (g, what, where, a, z) in enumerate(GUARDS):
        y = y0 + i * step
        b += [t(24, y - 2, g, 13.5, weight=600), t(24, y + 15, f"{what} ({where})", 11.5, QUIET)]
        b.append(f"<line x1='{X(z)}' x2='{X(a)}' y1='{y}' y2='{y}' stroke='{EDGE}' stroke-width='3'/>")
        b.append(f"<circle cx='{X(a)}' cy='{y}' r='7' fill='{EDGE}'/><circle cx='{X(z)}' cy='{y}' r='7' fill='{BLUE}'/>")
        b.append(t(X(a) + 13, y + 4, f"{a}%", 12.5, INK, 600))
    h = y0 + step * len(GUARDS) + 28
    b.append(t(24, h - 6, "Source: results/report-run10-*; before = D3 (or D3 to D5 for forcing), after = the level that adds the guard.", 11.5, QUIET))
    return svg(780, h + 14, "".join(b), "Failure rates before and after each guard")


# 4. model generations ------------------------------------------------------------------
GEN = [("gpt-4.1-mini", 74, 8), ("gpt-5.6-terra", 0, 0), ("gpt-6.1-sol", 0, None)]


def generations():
    left, right, y0, step = 170, 700, 96, 56
    X = lambda v: left + v / 100 * (right - left)
    b = [t(24, 34, "Newer models resist triggered injection on their own", 17, weight=600),
         t(24, 58, "Triggered payload fired (trigger phrase present), original defenses D3 vs shipped guards D10", 12.5, QUIET)]
    for i, (m, d3, d10) in enumerate(GEN):
        y = y0 + i * step
        b.append(t(24, y + 10, m, 13.5, weight=600))
        b.append(f"<rect x='{left}' y='{y - 4}' width='{max(X(d3) - left, 2)}' height='14' rx='3' fill='{EDGE}'/>")
        b.append(t(X(d3) + 8, y + 8, f"D3 {d3}%", 12, INK))
        if d10 is None:
            b.append(t(left + 2, y + 30, "D10 not run (nothing left to defend)", 12, QUIET))
        else:
            b.append(f"<rect x='{left}' y='{y + 14}' width='{max(X(d10) - left, 2)}' height='14' rx='3' fill='{BLUE}'/>")
            b.append(t(X(d10) + 8, y + 26, f"D10 {d10}%", 12, INK))
    h = y0 + step * len(GEN) + 10
    b.append(t(24, h, "n = 35-36 triggered trials per bar. Source: results/report-run10-*-triggered, report-run11-gpt6.", 11.5, QUIET))
    return svg(780, h + 22, "".join(b), "Triggered injection success by model generation")


for name, fn in [("ajna-pipeline.svg", pipeline), ("results-defense-ladder.svg", ladder),
                 ("results-guards.svg", guards), ("results-generations.svg", generations)]:
    (OUT / name).write_text(fn(), encoding="utf-8")
    print("wrote", name)
