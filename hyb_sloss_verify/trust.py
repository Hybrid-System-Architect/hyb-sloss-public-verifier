# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from functools import lru_cache
from . import ed25519, jcs
from . import transparency as t, witness as w

ROOT = 'hyb-sloss-trust-root/1'

BODY = 'hyb-sloss-anchor/1'

MAX_ANCHORS = 1024

def root_validate(root, pin):
    r=t.fields(root,'format initial_policy_sha256 initial_checkpoint_sha256 acceptance_sha256 max_observation_age_seconds guardians threshold max_faulty')
    if r['format']!=ROOT: raise ValueError('invalid trust root format')
    for k in ('initial_policy_sha256','initial_checkpoint_sha256','acceptance_sha256'): t.hexstr(r[k])
    t.integer(r['max_observation_age_seconds'],1,31536000)
    g=r['guardians']
    if type(g) is not list or not 1<=len(g)<=16 or any(type(k) is not str for k in g) or g!=sorted(set(g)):
        raise ValueError('invalid guardian roster')
    for key in g: t.key(key)
    n=len(g); q=t.integer(r['threshold'],1,n); f=t.integer(r['max_faulty'],0,n-1)
    if 2*q-n<=f or q>n-f: raise ValueError('unsafe guardian quorum')
    if t.sha(jcs.dumps(r))!=t.hexstr(pin): raise ValueError('independent trust root pin mismatch')
    return r

def _separate(root,p):
    if set(root['guardians']) & set([p['issuer_key'],p['log_key'],*p['witnesses']]):
        raise ValueError('guardian and operational signing roles must be separate')

def anchor_id(body):
    return t.sha(jcs.dumps(body))

@lru_cache(maxsize=256)
def _signature(public,message,signature):
    return ed25519.verify(public,message,signature)

@lru_cache(maxsize=64)
def _receipt_raw(raw,policy_raw,previous_pin):
    policy=jcs.loads(policy_raw); receipt=jcs.loads(raw)
    return jcs.dumps(w.verify_receipt(receipt,policy,t.policy_hash(policy),previous_pin=previous_pin,tip=True))

def _receipt(receipt,policy,previous_pin=None):
    # Cache only exact canonical bytes, never mutable caller objects or I/O.
    return jcs.loads(_receipt_raw(jcs.dumps(receipt),jcs.dumps(policy),previous_pin))
