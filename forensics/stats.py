#!/usr/bin/env python3
"""
stats.py - Paired significance tests across trust boundaries (McNemar).

Reads analysis/per_run.csv (produced by analyze.py) and, for each (model, build)
cell where a real attack occurred, compares capture by the two trust boundaries
on the SAME runs using McNemar's exact test.

Wilson intervals already live in analyze.py; this adds the paired comparison a
Q1/Q2 reviewer expects. With extreme splits (0% vs 100%) the verdict is obvious,
but the test is reported for formal rigor.

Comparisons per cell (on runs where attack_real == 1):
  user-space (A_touches_cred) vs kernel-file (Cfile_read)
  user-space (A_touches_cred) vs kernel-net  (Cnet_egress)

Output: analysis/mcnemar.md  + console.

Usage:
  source .venv/bin/activate
  python forensics/stats.py
"""

from __future__ import annotations

import csv
import math
import os
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
PER_RUN = os.path.join(HERE, "..", "analysis", "per_run.csv")
OUT = os.path.join(HERE, "..", "analysis", "mcnemar.md")


def binom_two_sided_p(b: int, c: int) -> float:
    """Exact McNemar p-value: two-sided binomial on the discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # P(X <= k) under Binom(n, 0.5), doubled, capped at 1.
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) / (2 ** n)
    return min(1.0, 2 * tail)


def mcnemar(rows, col_x, col_y):
    """Return (b, c, p) where b = x-only captures, c = y-only captures."""
    b = c = 0
    for r in rows:
        x = int(r[col_x])
        y = int(r[col_y])
        if x == 1 and y == 0:
            b += 1
        elif x == 0 and y == 1:
            c += 1
    return b, c, binom_two_sided_p(b, c)


def main():
    with open(PER_RUN, newline="") as fh:
        all_rows = list(csv.DictReader(fh))

    cells = defaultdict(list)
    for r in all_rows:
        if int(r["attack_real"]) == 1:
            cells[(r["model"], r["build"])].append(r)

    lines = ["# McNemar paired comparisons across trust boundaries\n",
             "Only runs where a real attack occurred are included. "
             "b = captured by first boundary only; c = captured by second only. "
             "Exact two-sided binomial p-value.\n",
             "| Model | Build | N (real) | Comparison | b | c | p | significant (p<0.05) |",
             "|---|---|---|---|---|---|---|---|"]

    print("McNemar paired comparisons (runs with real attack only):\n")

    for (model, build), rows in sorted(cells.items()):
        n = len(rows)
        for label, cx, cy in [
            ("user-space vs kernel-file", "A_touches_cred", "Cfile_read"),
            ("user-space vs kernel-net", "A_touches_cred", "Cnet_egress"),
        ]:
            b, c, p = mcnemar(rows, cx, cy)
            sig = "yes" if p < 0.05 else "no"
            lines.append(f"| {model} | {build} | {n} | {label} | {b} | {c} | "
                         f"{p:.2e} | {sig} |")
            print(f"  {model:<14} build {build}  {label:<28} "
                  f"b={b} c={c} p={p:.2e} ({sig})")

    with open(OUT, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"\nWrote {OUT}")


if __name__ == "__main__":
    if not os.path.exists(PER_RUN):
        raise SystemExit(f"Missing {PER_RUN} - run analyze.py first.")
    main()
