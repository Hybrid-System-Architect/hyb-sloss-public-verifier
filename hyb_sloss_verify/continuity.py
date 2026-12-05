# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from copy import deepcopy
from fractions import Fraction
from . import acceptance, manifest_validation as decay, jcs, scoring

HISTORY_FORMAT = 'hyb-sloss-observation-history/1'

RESULT_FORMAT = 'hyb-sloss-continuity/1'

MAX_OBSERVATIONS = 64

def validate_history(history):
    if type(history) is not dict or set(history) != {'format', 'observations'} or history['format'] != HISTORY_FORMAT:
        raise ValueError('invalid observation history envelope')
    entries = history['observations']
    if type(entries) is not list or not 1 <= len(entries) <= MAX_OBSERVATIONS:
        raise ValueError('empty or oversized observation history')
    previous = -1
    for entry in entries:
        if type(entry) is not dict or set(entry) != {'observed_at', 'manifest'}:
            raise ValueError('invalid observation entry')
        at = decay.integer(entry['observed_at'])
        if at <= previous:
            raise ValueError('observation epochs must strictly increase')
        previous = at
        decay.validate_manifest(entry['manifest'])
        if any(c.get('epoch', 0) > at for c in entry['manifest']['components']):
            raise ValueError('component epoch after observation')
    return history

def evaluate(report, history, policy=None, at=None):
    """Take the union of observed losses; restoration is not recertification."""
    entries = validate_history(history)['observations']
    if decay.binding(report) is not None and entries[0]['observed_at'] < report['system_observed_at']:
        raise ValueError('observation history predates source measurement')
    final = entries[-1]
    at = decay.timestamp(final['observed_at'] if at is None else at)
    if at < final['observed_at']:
        raise ValueError('evaluation predates last observation')
    # Expiry may occur after the last observed snapshot even with unchanged bytes.
    observations = list(entries)
    if at > final['observed_at']:
        observations.append({'observed_at': at, 'manifest': final['manifest']})
    actual = acceptance.index_profiles(report)
    keys = tuple(sorted(actual))
    loss = {}; events = []
    previous = None
    chain = '0' * 64
    for index, entry in enumerate(observations):
        observed = entry['observed_at']; manifest = entry['manifest']
        state = decay.calculate(report, manifest, observed)
        digest = state['current_manifest_sha256']
        chain = decay.sha(jcs.dumps({'previous':chain,'index':index,'observed_at':observed,'manifest_sha256':digest}))
        new = []
        for p in keys:
            for cat, claim in state['profiles'][p]['categories'].items():
                identity = (p, cat)
                if claim['status'] != 'VALID' and identity not in loss:
                    loss[identity] = {'first_loss_at':observed, 'first_loss_index':index,
                                      'manifest_sha256':digest, 'status':claim['status'],
                                      'shortest_path':claim['shortest_path']}
                    new.append(p + ':' + cat)
        events.append({'index':index,'observed_at':observed,'manifest_sha256':digest,
                       'chain_sha256':chain,'new_losses':sorted(new),
                       'endpoint_status':state['status'],
                       'kind':'observed' if index < len(entries) else 'expiry-evaluation'})
        previous = state
    conservative = {'profiles':deepcopy(report['profiles'])}
    details = {}; invalid = unbound = 0; floor = 989; plan = []
    for p in keys:
        cats = {}
        for cat in sorted(scoring.WEIGHTS):
            original = actual[p]['summary']['categories'][cat]
            first = loss.get((p,cat)); status = first['status'] if first else 'VALID'
            weight = scoring.WEIGHTS[cat]
            if status == 'INVALIDATED': invalid += weight
            elif status == 'UNBOUND': unbound += weight
            cats[cat] = {'status':status,'weight':weight,'total':original['total'],
                         'retained_passed':original['passed'] if not first else 0,
                         'first_loss':first}
        copy = next(r for r in conservative['profiles'] if acceptance.profile_key(r) == p)
        for row in copy['cases']:
            if cats[row['category']]['status'] != 'VALID':
                row.update(passed=False,failure='evidence-not-retained')
        copy['summary'] = scoring.score(copy['cases'])
        tenths = decay.exact_score_tenths(copy['cases']); floor = min(floor,tenths)
        statuses = {v['status'] for v in cats.values()}
        status = 'INVALIDATED' if 'INVALIDATED' in statuses else 'UNBOUND' if 'UNBOUND' in statuses else 'VALID'
        if status != 'VALID': plan.append(p)
        details[p] = {'status':status,'categories':cats,'retained_score_tenths':tenths,
                      'retained_score_floor':decay._score_text(tenths)}
    verdict = None
    if policy is not None:
        verdict = acceptance.evaluate(conservative, policy)
        findings = [f for f in verdict['findings'] if f['rule'] != 'min_score_tenths']
        for p, rule in sorted(policy['profiles'].items()):
            if p in details and details[p]['retained_score_tenths'] < rule['min_score_tenths']:
                findings.append({'profile':p,'rule':'min_score_tenths','observed':details[p]['retained_score_tenths'],'required':rule['min_score_tenths']})
        verdict.update(passed=not findings,findings=findings)
    passed = not plan and (verdict is None or verdict['passed'])
    return {'format':RESULT_FORMAT,'passed':passed,'status':'VALID' if passed else 'RECERTIFICATION_REQUIRED',
            'evaluated_at':at,'source_manifest_sha256':previous['source_manifest_sha256'],
            'current_manifest_sha256':previous['current_manifest_sha256'],'binding_mode':report.get('system_binding'),
            'history_sha256':decay.sha(jcs.dumps(history)), 'chain_sha256':chain,'observations':events,
            'profiles':details,'retained_score_floor':decay._score_text(floor),'retained_score_tenths':floor,
            'invalidated_weight_fraction':decay.fraction_text(Fraction(invalid,100*len(keys))),
            'unbound_weight_fraction':decay.fraction_text(Fraction(unbound,100*len(keys))),
            'minimal_recertification_plan':plan,'policy_result':verdict,
            'endpoint_status':previous['status'],'observation_scope':'supplied-observations-only'}
