# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from . import ed25519, jcs
from . import transparency as t

APPROVAL = 'hyb-sloss-evidence-approval/1'

RECEIPT = 'hyb-sloss-evidence-receipt/1'

DOMAIN = b'HYB-SLOSS evidence-validating approval/v1\x00'

def _pin(policy, pin):
    p = t.validate_policy(policy)
    if t.policy_hash(p) != t.hexstr(pin):
        raise ValueError('witness policy does not match independent pin')
    return p

def verify_approvals(approvals, checkpoint, policy):
    if type(approvals) is not list or len(approvals) > len(policy['witnesses']):
        raise ValueError('invalid evidence approvals')
    digest = t.checkpoint_hash(checkpoint); seen = set()
    for a in approvals:
        t.fields(a, 'payload signature')
        v = t.fields(a['payload'], 'format checkpoint_sha256 witness_key')
        w = v['witness_key']
        if v['format'] != APPROVAL or v['checkpoint_sha256'] != digest or type(w) is not str or w not in policy['witnesses'] or w in seen:
            raise ValueError('wrong, unauthorized or duplicate evidence approval')
        if not ed25519.verify(bytes.fromhex(w), DOMAIN + jcs.dumps(v), bytes.fromhex(t.hexstr(a['signature'],128))):
            raise ValueError('invalid evidence witness signature')
        seen.add(w)
    if len(seen) < policy['threshold']:
        raise ValueError('insufficient evidence-validating witness approvals')
    return len(seen)

def verify_receipt(r, policy, policy_pin, pin=None, previous_pin=None, tip=False):
    p = _pin(policy, policy_pin)
    t.fields(r,'format checkpoint entry index inclusion approvals extension')
    if r['format'] != RECEIPT:
        raise ValueError('not an evidence-validating receipt')
    c = r['checkpoint']; v = t.verify_checkpoint(c,p); digest=t.checkpoint_hash(c)
    if pin is not None and digest != t.hexstr(pin):
        raise ValueError('checkpoint does not match independent pin')
    count = verify_approvals(r['approvals'], c, p)
    t.verify_inclusion(r['entry'],r['index'],v['size'],r['inclusion'],v['root_sha256'])
    if tip and r['index'] != v['size']-1:
        raise ValueError('publication is not the checkpoint tip')
    ext=r['extension']
    if ext is not None:
        t.fields(ext,'checkpoint proof'); old=t.verify_checkpoint(ext['checkpoint'],p)
        if previous_pin is not None and t.checkpoint_hash(ext['checkpoint']) != t.hexstr(previous_pin):
            raise ValueError('previous checkpoint does not match stored head')
        t.verify_extension(old,v,ext['proof'])
    elif previous_pin is not None:
        raise ValueError('stored head requires consistency proof')
    return {'format':'hyb-sloss-evidence-receipt-result/1','passed':True,
            'checkpoint_sha256':digest,'size':v['size'],'index':r['index'],'witness_count':count,
            'tip':r['index']==v['size']-1,'entry':r['entry']}
