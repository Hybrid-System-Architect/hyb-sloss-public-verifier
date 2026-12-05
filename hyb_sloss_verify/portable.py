# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from . import jcs, trust, proofs
from . import transparency as t

FORMAT='hyb-sloss-portable-seal/1'

PROPOSAL='hyb-sloss-portable-proposal/1'

VOTE='hyb-sloss-portable-vote/1'

DOMAIN=b'HYB-SLOSS portable governance vote/v1\x00'

MAX_ITEMS=4096

KEYS=('policies','logs','issuers','operators','guardians')

def _hashlist(values):
    if type(values) is not list or len(values)>MAX_ITEMS or any(type(x) is not str for x in values) or values!=sorted(set(values)):
        raise ValueError('invalid revocation registry')
    for x in values: t.hexstr(x)
    return values

def _conflicts(items,registry):
    if type(items) is not list or len(items)>MAX_ITEMS: raise ValueError('invalid conflict registry')
    ids=[]; logs=set()
    for item in items:
        t.fields(item,'policy comparison'); policy=t.validate_policy(item['policy']); pin=t.policy_hash(policy)
        if pin not in registry['policies']: raise ValueError('conflict policy outside authenticated history')
        result=proofs.verify_conflict(item['comparison'],policy,pin)
        if result['status']!='EQUIVOCATION': raise ValueError('only conclusive equivocation can contest a log')
        ids.append(digest(item)); logs.add(policy['log_id'])
    if ids!=sorted(set(ids)): raise ValueError('noncanonical conflict registry')
    return logs

def digest(value):
    return t.sha(jcs.dumps(value))

def seal_id(value):
    return digest(value['payload'])

def _sets(value):
    t.fields(value,' '.join(KEYS))
    out={}
    for name in KEYS:
        values=value[name]
        if type(values) is not list or len(values)>MAX_ITEMS or any(type(v) is not str for v in values) or values!=sorted(set(values)):
            raise ValueError('invalid retired identity registry')
        for item in values:
            if name!='logs': t.hexstr(item)
            elif not item or len(item)>96: raise ValueError('invalid log registry identity')
        out[name]=set(values)
    if out['issuers'] & out['operators'] or out['guardians'] & (out['issuers'] | out['operators']):
        raise ValueError('historical signing role collision')
    return out

def _root_for(source,anchor,roster,threshold,faults):
    r=dict(source,initial_policy_sha256=t.policy_hash(anchor['policy']),initial_checkpoint_sha256=t.checkpoint_hash(anchor['receipt']['checkpoint']),guardians=sorted(roster),threshold=threshold,max_faulty=faults)
    trust.root_validate(r,digest(r)); trust._separate(r,anchor['policy'])
    return r

def _body(body,source,source_pin,prior=None):
    trust.root_validate(source,source_pin)
    b=t.fields(body,'format source_root_sha256 previous_sha256 generation source_count source_tip source_prefix registry active_root revoked_reports revoked_issuers conflicts')
    if b['format']!=PROPOSAL or b['source_root_sha256']!=source_pin: raise ValueError('seal source root mismatch')
    generation=t.integer(b['generation'],0,2**32-1); count=t.integer(b['source_count'],1,2**53-1)
    t.hexstr(b['source_prefix']); sets=_sets(b['registry'])
    rev=_hashlist(b['revoked_reports']); revoked_issuers=_hashlist(b['revoked_issuers'])
    if not set(revoked_issuers)<=sets['issuers']: raise ValueError('issuer revocation outside authenticated history')
    _conflicts(b['conflicts'],sets)
    if prior is None:
        # Detached mode intentionally cannot authenticate the omitted predecessor.
        if b['previous_sha256'] is not None: t.hexstr(b['previous_sha256'])
        if generation==0 and b['previous_sha256'] is not None: raise ValueError('invalid genesis predecessor')
        if generation>0 and b['previous_sha256'] is None: raise ValueError('missing predecessor commitment')
    else:
        if source!=prior['payload']['active_root'] or b['previous_sha256']!=seal_id(prior) or generation!=prior['payload']['generation']+1 or count<=prior['payload']['source_count']:
            raise ValueError('portable history discontinuity')
        earlier=_sets(prior['payload']['registry'])
        if any(not earlier[k]<=sets[k] for k in KEYS): raise ValueError('retired identity history lost')
        if not set(prior['payload']['revoked_reports'])<=set(rev) or not set(prior['payload']['revoked_issuers'])<=set(revoked_issuers): raise ValueError('revocation history lost')
        if not {digest(x) for x in prior['payload']['conflicts']}<={digest(x) for x in b['conflicts']}: raise ValueError('conflict history lost')
    anchor=t.fields(b['source_tip'],'format root_sha256 sequence epoch previous_sha256 mode policy receipt handover')
    if anchor['format']!=trust.BODY or anchor['root_sha256']!=source_pin: raise ValueError('source anchor mismatch')
    t.integer(anchor['sequence'],0,trust.MAX_ANCHORS-1); t.integer(anchor['epoch'],0,trust.MAX_ANCHORS-1)
    policy=t.validate_policy(anchor['policy']); trust._separate(source,policy)
    if policy['max_observation_age_seconds']>source['max_observation_age_seconds']: raise ValueError('freshness ceiling weakened')
    if anchor['mode'] not in ('BOOTSTRAP','ADVANCE','JOINT_ROTATION','ISSUER_ROTATION','RECOVERY'): raise ValueError('unknown source anchor mode')
    if anchor['sequence']==0 and (anchor['epoch']!=0 or anchor['previous_sha256'] is not None or anchor['mode']!='BOOTSTRAP'): raise ValueError('invalid source bootstrap')
    if anchor['sequence']>0:
        t.hexstr(anchor['previous_sha256'])
        if anchor['mode']=='BOOTSTRAP' or anchor['epoch']>anchor['sequence']: raise ValueError('invalid source anchor position')
    receipt=trust._receipt(anchor['receipt'],policy)
    if receipt['entry']['issuer_sha256']!=t.sha(bytes.fromhex(policy['issuer_key'])): raise ValueError('source entry issuer mismatch')
    active=b['active_root']; expected=_root_for(source,anchor,active['guardians'],active['threshold'],active['max_faulty'])
    if active!=expected or digest(active)==source_pin: raise ValueError('rebased trust root must be distinct')
    if not set(source['guardians']+active['guardians'])<=sets['guardians'] or t.policy_hash(policy) not in sets['policies'] or policy['log_id'] not in sets['logs'] or policy['issuer_key'] not in sets['issuers'] or not {policy['log_key'],*policy['witnesses']}<=sets['operators']:
        raise ValueError('incomplete identity registry')
    if prior is not None:
        old=set(source['guardians']); retired=_sets(prior['payload']['registry'])['guardians']-old
        if retired & set(active['guardians']): raise ValueError('retired guardian reused')
        if anchor['receipt']['entry']['observed_at']<prior['payload']['source_tip']['receipt']['entry']['observed_at']:
            raise ValueError('portable observation rollback')
    return b

def _verify_votes(body,votes,root,role):
    if type(votes) is not list or not root['threshold']<=len(votes)<=len(root['guardians']): raise ValueError('insufficient or oversized seal quorum')
    keys=[]; ident=digest(body)
    for vote in votes:
        t.fields(vote,'payload signature'); v=t.fields(vote['payload'],'format proposal_sha256 role guardian_key')
        key=v['guardian_key']
        if v['format']!=VOTE or v['proposal_sha256']!=ident or v['role']!=role or key not in root['guardians'] or key in keys:
            raise ValueError('wrong, duplicate or unauthorized seal vote')
        if not trust._signature(bytes.fromhex(key),DOMAIN+jcs.dumps(v),bytes.fromhex(t.hexstr(vote['signature'],128))): raise ValueError('invalid seal vote signature')
        keys.append(key)
    if keys!=sorted(keys): raise ValueError('noncanonical seal vote order')

def verify_seal(seal,source,source_pin,expected_pin,previous=None):
    """Verify a detached seal under independently trusted source-root and seal pins."""
    t.fields(seal,'format payload old_votes new_votes')
    if seal['format']!=FORMAT or seal_id(seal)!=t.hexstr(expected_pin): raise ValueError('portable seal pin mismatch')
    b=_body(seal['payload'],source,source_pin,previous)
    _verify_votes(b,seal['old_votes'],source,'old'); _verify_votes(b,seal['new_votes'],b['active_root'],'new')
    return {'format':'hyb-sloss-portable-verification/1','passed':True,'seal_sha256':seal_id(seal),'active_root_sha256':digest(b['active_root']),'source_count':b['source_count'],'generation':b['generation'],'source_tip_sha256':trust.anchor_id(b['source_tip']),'verification_scope':'quorum-attested-compaction'}
