# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from bisect import bisect_left
from . import transparency as t

MULTI='hyb-sloss-multiproof/1'

CONFLICT='hyb-sloss-checkpoint-comparison/1'

def _indices(indices,size):
    t.integer(size,1,t.MAX_LEAVES)
    if type(indices) is not list or not indices or any(type(i) is not int or not 0<=i<size for i in indices) or indices!=sorted(set(indices)):
        raise ValueError('selection must be nonempty, unique, sorted and within the tree')
    return indices

def _cover(size,indices):
    """Canonical left-to-right maximal undisclosed subtree ranges."""
    _indices(indices,size)
    result=[]
    def walk(start,n,lo,hi):
        if lo==hi: result.append((start,n)); return
        if n==1: return
        k=t.split(n); mid=bisect_left(indices,start+k,lo,hi)
        walk(start,k,lo,mid); walk(start+k,n-k,mid,hi)
    walk(0,size,0,len(indices))
    return result

def verify(proof,policy,policy_pin,checkpoint_pin):
    t.fields(proof,'format checkpoint indices entries siblings')
    if proof['format']!=MULTI or t.policy_hash(policy)!=t.hexstr(policy_pin): raise ValueError('multiproof format or policy pin mismatch')
    checkpoint=proof['checkpoint']; p=t.verify_checkpoint(checkpoint,policy)
    if t.checkpoint_hash(checkpoint)!=t.hexstr(checkpoint_pin): raise ValueError('multiproof checkpoint pin mismatch')
    size=p['size']; ix=_indices(proof['indices'],size); entries=proof['entries']; siblings=proof['siblings']
    if type(entries) is not list or len(entries)!=len(ix) or type(siblings) is not list or len(siblings)!=len(_cover(size,ix)):
        raise ValueError('multiproof dimensions differ')
    if any(t.validate_entry(e)['issuer_sha256']!=t.sha(bytes.fromhex(policy['issuer_key'])) for e in entries): raise ValueError('multiproof issuer mismatch')
    hashes={i:t.leaf(e) for i,e in zip(ix,entries,strict=True)}; covered=iter(bytes.fromhex(t.hexstr(x)) for x in siblings)
    def walk(start,n,lo,hi):
        if lo==hi: return next(covered)
        if n==1: return hashes[start]
        k=t.split(n); mid=bisect_left(ix,start+k,lo,hi)
        return t.node(walk(start,k,lo,mid),walk(start+k,n-k,mid,hi))
    if walk(0,size,0,len(ix)).hex()!=p['root_sha256']: raise ValueError('multiproof root mismatch')
    return {'format':'hyb-sloss-multiproof-verification/1','passed':True,'checkpoint_sha256':checkpoint_pin,'tree_size':size,'selected':len(ix),'hashes':len(siblings)}

def compare_checkpoints(first,second,policy,policy_pin,extension=None):
    """Signed same-size conflicts are conclusive; missing/invalid proofs are not."""
    if t.policy_hash(policy)!=t.hexstr(policy_pin): raise ValueError('comparison policy pin mismatch')
    a=t.verify_checkpoint(first,policy); b=t.verify_checkpoint(second,policy)
    if a['size']>b['size']: first,second,a,b=second,first,b,a
    if a['size']==b['size']:
        if extension is not None: raise ValueError('same-size comparison does not take extension proof')
        status='CONSISTENT' if a['root_sha256']==b['root_sha256'] else 'EQUIVOCATION'
    elif extension is None: status='INSUFFICIENT_EVIDENCE'
    else:
        t.verify_extension(a,b,extension); status='CONSISTENT'
    return {'format':CONFLICT,'policy_sha256':policy_pin,'first':first,'second':second,'extension':extension,'status':status,'passed':status=='CONSISTENT'}

def verify_conflict(document,policy,policy_pin):
    t.fields(document,'format policy_sha256 first second extension status passed')
    expected=compare_checkpoints(document['first'],document['second'],policy,policy_pin,document['extension'])
    if document!=expected: raise ValueError('checkpoint comparison result is not reproducible')
    return expected
