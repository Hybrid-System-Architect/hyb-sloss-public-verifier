# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
import json
import math

MAX_BYTES = 8 * 1024 * 1024

MAX_DEPTH = 128

def _nearest(a, b):
    q, r = divmod(a, b)
    return q + (2*r > b or (2*r == b and q & 1))

def _decimal_exponent(a, b):
    e = len(str(a)) - len(str(b))
    if (a < b * 10**e if e >= 0 else a * 10**(-e) < b):
        e -= 1
    return e

def number(value):
    if type(value) not in (int, float):
        raise ValueError('not a JSON number')
    try:
        x = float(value)
    except OverflowError as exc:
        raise ValueError('number outside binary64') from exc
    if not math.isfinite(x):
        raise ValueError('non-finite number')
    if x == 0.0:
        return '0'
    sign = '-' if x < 0 else ''
    x = abs(x)
    a, b = x.as_integer_ratio()
    e = _decimal_exponent(a, b)
    # The closest integer on a decimal lattice is selected with even ties.
    # Around binary exponent transitions the rounding interval is asymmetric:
    # also test the adjacent lattice points before increasing precision.
    for digits in range(1, 18):
        power = e - digits + 1
        num, den = (a, b*10**power) if power >= 0 else (a*10**(-power), b)
        center = _nearest(num, den)
        candidates = []
        for c in (center, center-1, center+1):
            if c > 0 and float(f'{c}e{power}') == x:
                candidates.append(c)
        if candidates:
            c = min(candidates, key=lambda k: (abs(k*den-num), k % 2, k))
            break
    else:
        raise ArithmeticError('binary64 decimal conversion failed')
    while c % 10 == 0:
        c //= 10
        power += 1
    s = str(c)
    n = len(s) + power
    if 0 < n <= 21:
        body = s+'0'*(n-len(s)) if n >= len(s) else s[:n]+'.'+s[n:]
    elif -6 < n <= 0:
        body = '0.'+'0'*(-n)+s
    else:
        k = n-1
        body = s[0]+('.'+s[1:] if len(s)>1 else '')+'e'+('+' if k>=0 else '-')+str(abs(k))
    return sign+body

def _string(s):
    if type(s) is not str:
        raise ValueError('JSON object keys must be strings')
    try:
        s.encode('utf-8', 'strict')
    except UnicodeEncodeError as exc:
        raise ValueError('lone surrogate') from exc
    return json.dumps(s, ensure_ascii=False, separators=(',', ':'))

def dumps(value):
    def visit(x, depth):
        if depth > MAX_DEPTH:
            raise ValueError('nesting limit')
        if x is None:
            return 'null'
        if type(x) is bool:
            return 'true' if x else 'false'
        if type(x) in (float,int):
            return number(x)
        if type(x) is str:
            return _string(x)
        if type(x) is list:
            return '['+','.join(visit(v,depth+1) for v in x)+']'
        if type(x) is dict:
            for k in x:
                _string(k)
            keys = sorted(x, key=lambda k:k.encode('utf-16-be'))
            return '{'+','.join(_string(k)+':'+visit(x[k],depth+1) for k in keys)+'}'
        raise ValueError('unsupported JSON type')
    raw = visit(value,0).encode('utf-8')
    if len(raw)>MAX_BYTES:
        raise ValueError('JSON size limit')
    return raw

def _pairs(pairs):
    out = {}
    for k,v in pairs:
        if k in out:
            raise ValueError('duplicate key')
        out[k]=v
    return out

def _constant(s):
    raise ValueError('non-finite JSON token: '+s)

def _integer(s):
    # Parse through binary64 as ECMAScript does. Keep exact integer types
    # where this does not change the binary64 value.
    x = float(s)
    if not math.isfinite(x):
        raise ValueError('integer outside binary64')
    if len(s)<20:
        n=int(s)
        if n == x:
            return n
    return x

def loads(raw):
    if not isinstance(raw, (str, bytes)):
        raise ValueError('expected JSON text')
    try:
        if isinstance(raw,str):
            raw=raw.encode('utf-8')
        if len(raw)>MAX_BYTES:
            raise ValueError('JSON size limit')
        result=json.loads(raw.decode('utf-8','strict'),object_pairs_hook=_pairs,
                          parse_constant=_constant,parse_int=_integer)
        dumps(result)  # enforces finite numbers, Unicode and depth
        return result
    except (RecursionError,UnicodeError,OverflowError) as exc:
        raise ValueError('invalid or oversized JSON') from exc
