# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
import hashlib
from functools import lru_cache
import re
from . import certificate, continuity, ed25519, jcs

POLICY = 'hyb-sloss-witness-policy/1'

CHECKPOINT = 'hyb-sloss-checkpoint/1'

LOG_DOMAIN = b'HYB-SLOSS publication checkpoint/v1\x00'

MAX_LEAVES = 32768

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def hexstr(v, n=64):
    if type(v) is not str or not re.fullmatch('[0-9a-f]{'+str(n)+'}', v):
        raise ValueError('invalid hexadecimal field')
    return v

def integer(v, lo, hi):
    if type(v) is not int or not lo <= v <= hi:
        raise ValueError('invalid integer field')
    return v

def fields(v, names):
    if type(v) is not dict or set(v) != set(names.split()):
        raise ValueError('invalid transparency object schema')
    return v

@lru_cache(maxsize=128)
def _valid_key(v):
    raw = bytes.fromhex(hexstr(v))
    if not ed25519._prime(ed25519._decode(raw)):
        raise ValueError('invalid public key subgroup')
    return raw

def key(v):
    return _valid_key(hexstr(v))

def validate_policy(p):
    fields(p, 'format log_id log_key issuer_key witnesses threshold max_faulty max_observation_age_seconds')
    if p['format'] != POLICY or type(p['log_id']) is not str or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,95}', p['log_id']):
        raise ValueError('invalid witness policy format or log identity')
    key(p['log_key']); key(p['issuer_key']); ws = p['witnesses']
    if type(ws) is not list or not 1 <= len(ws) <= 16 or any(type(x) is not str for x in ws):
        raise ValueError('invalid witness set')
    if ws != sorted(set(ws)) or p['log_key'] in ws or p['issuer_key'] in ws or p['issuer_key']==p['log_key']:
        raise ValueError('issuer, log and sorted unique witness keys must be separate')
    for w in ws: key(w)
    n = len(ws); t = integer(p['threshold'], 1, n); f = integer(p['max_faulty'], 0, n-1)
    if 2*t-n <= f or t > n-f:
        raise ValueError('quorums must intersect in an honest witness and remain available with f faults')
    integer(p['max_observation_age_seconds'],1,31536000)
    return p

def policy_hash(p):
    return sha(jcs.dumps(validate_policy(p)))

def read(path):
    raw = certificate._regular(path, jcs.MAX_BYTES)
    obj = jcs.loads(raw)
    if raw != jcs.dumps(obj): raise ValueError('transparency input is not canonical JCS')
    return obj

def validate_entry(e):
    fields(e, 'certificate_sha256 report_sha256 issuer_sha256 history_sha256 manifest_sha256 observed_at measured_at status observation_hashes composition')
    for name in ('certificate_sha256','report_sha256','issuer_sha256','history_sha256','manifest_sha256'): hexstr(e[name])
    integer(e['observed_at'],0,2**53-1); integer(e['measured_at'],0,e['observed_at'])
    hashes=e['observation_hashes']
    if type(hashes) is not list or not 1<=len(hashes)<=continuity.MAX_OBSERVATIONS: raise ValueError('invalid observation commitment list')
    for digest in hashes: hexstr(digest)
    if e['status'] not in ('VALID','RECERTIFICATION_REQUIRED'): raise ValueError('invalid publication status')
    if e['composition'] is not None:
        c=fields(e['composition'],'parent_report_sha256 history_hashes')
        hexstr(c['parent_report_sha256'])
        if type(c['history_hashes']) is not list or not 1<=len(c['history_hashes'])<=continuity.MAX_OBSERVATIONS: raise ValueError('composition requires observed history')
        for h in c['history_hashes']: hexstr(h)
    return e

def leaf(entry):
    return hashlib.sha256(b'\x00'+jcs.dumps(validate_entry(entry))).digest()

def node(left, right):
    return hashlib.sha256(b'\x01'+left+right).digest()

def split(n):
    return 1 << ((n-1).bit_length()-1)

def root(leaves):
    n = len(leaves)
    if not n: return hashlib.sha256(b'').digest()
    if n == 1: return leaves[0]
    k = split(n)
    return node(root(leaves[:k]), root(leaves[k:]))

def verify_inclusion(entry,index,size,proof,expected):
    integer(size,1,MAX_LEAVES); integer(index,0,size-1); hexstr(expected)
    if type(proof) is not list or len(proof)>size.bit_length(): raise ValueError('invalid inclusion proof length')
    siblings=[bytes.fromhex(hexstr(x)) for x in proof]; sides=[]
    n=size; i=index
    while n>1:
        k=split(n)
        if i<k: sides.append(False); n=k
        else: sides.append(True); n-=k; i-=k
    if len(sides)!=len(siblings): raise ValueError('incorrect inclusion proof length')
    h=leaf(entry)
    for left,s in zip(reversed(sides),siblings): h=node(s,h) if left else node(h,s)
    if h.hex()!=expected: raise ValueError('inclusion proof root mismatch')
    return True

def ranges(start,end):
    """Unique maximal aligned dyadic partition of [start,end)."""
    result=[]
    while start<end:
        width=1<<((end-start).bit_length()-1)
        if start: width=min(width,start & -start)
        result.append((start,width)); start+=width
    return result

def fold(parts):
    stack=[]
    for width,h in parts:
        while stack and stack[-1][0]==width:
            _,previous=stack.pop(); h=node(previous,h); width*=2
        stack.append((width,h))
    if not stack: return root([])
    h=stack[-1][1]
    for _,left in reversed(stack[:-1]): h=node(left,h)
    return h

def verify_extension(old,new,proof):
    """Verify a compact-range consistency proof, not RFC 9162 proof encoding."""
    m=old['size']; n=new['size']; integer(m,1,MAX_LEAVES); integer(n,m,MAX_LEAVES)
    fields(proof,'prefix suffix')
    if type(proof['prefix']) is not list or type(proof['suffix']) is not list: raise ValueError('invalid consistency proof')
    a=ranges(0,m); b=ranges(m,n)
    if len(a)!=len(proof['prefix']) or len(b)!=len(proof['suffix']): raise ValueError('incorrect consistency proof length')
    left=[(w,bytes.fromhex(hexstr(h))) for (_,w),h in zip(a,proof['prefix'])]
    right=[(w,bytes.fromhex(hexstr(h))) for (_,w),h in zip(b,proof['suffix'])]
    if fold(left).hex()!=old['root_sha256'] or fold(left+right).hex()!=new['root_sha256']:
        raise ValueError('append-only consistency proof root mismatch')
    return True

def verify_checkpoint(c,policy):
    p=validate_policy(policy); fields(c,'payload signature'); v=fields(c['payload'],'format log_id policy_sha256 size root_sha256')
    if v['format']!=CHECKPOINT or v['log_id']!=p['log_id'] or v['policy_sha256']!=policy_hash(p): raise ValueError('checkpoint policy or scope mismatch')
    integer(v['size'],1,MAX_LEAVES); hexstr(v['root_sha256'])
    if not ed25519.verify(bytes.fromhex(p['log_key']),LOG_DOMAIN+jcs.dumps(v),bytes.fromhex(hexstr(c['signature'],128))): raise ValueError('invalid log signature')
    return v

def checkpoint_hash(c): return sha(jcs.dumps(c))
