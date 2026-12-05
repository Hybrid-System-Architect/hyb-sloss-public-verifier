# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from collections import Counter
from decimal import Decimal, ROUND_DOWN, localcontext
from fractions import Fraction

WEIGHTS = {'expect_accept': 15, 'expect_reject': 45, 'expect_transform': 25, 'framing': 8, 'state': 7}

MINIMUM = {'expect_accept': 60, 'expect_reject': 40, 'expect_transform': 20, 'framing': 1, 'state': 1}

def score(rows):
    if type(rows) is not list:
        raise ValueError('expected result row list')
    for r in rows:
        if (type(r) is not dict or not {'id','category','passed','failure'} <= r.keys()
                or type(r['id']) is not str or not r['id']
                or type(r['category']) is not str or r['category'] not in WEIGHTS
                or type(r['passed']) is not bool or r['passed'] != (r['failure'] is None)
                or (not r['passed'] and (type(r['failure']) is not str or not r['failure']))):
            raise ValueError('invalid result row')
    if len({r['id'] for r in rows}) != len(rows):
        raise ValueError('duplicate result ID')
    totals = Counter(r['category'] for r in rows)
    passes = Counter(r['category'] for r in rows if r['passed'])
    if totals['expect_accept'] != 60 or any(totals[k] < n for k, n in MINIMUM.items()):
        raise ValueError('incomplete mandatory matrix')
    misses = 60 - passes['expect_accept']
    q = sum((Fraction(w * passes[k], totals[k]) for k, w in WEIGHTS.items()), Fraction()) / 100
    with localcontext() as ctx:
        ctx.prec = 40
        quality = Decimal(q.numerator) / Decimal(q.denominator)
        points = Decimal(0) if misses > 3 else (Decimal(99) * (1 - (-Decimal('4.1') * quality ** 2).exp())).quantize(Decimal('.1'), rounding=ROUND_DOWN)
    return {'score': float(points), 'tier': None if misses > 3 else min(10, int(points) // 10 + 1),
            'status': 'DISQUALIFIED: OVER-REJECTION' if misses > 3 else 'SCORED',
            'positive_total': 60, 'positive_misses': misses, 'false_rejection_percent': round(misses * 100 / 60, 4),
            'quality_fraction': f'{q.numerator}/{q.denominator}', 'passed': sum(passes.values()), 'total': len(rows),
            'categories': {k: {'passed': passes[k], 'total': totals[k], 'weight': w} for k, w in WEIGHTS.items()}}
