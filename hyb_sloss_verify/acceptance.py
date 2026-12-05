# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from . import scoring
import re

PROFILE_KEYS = frozenset(('hook-v1', 'mcp-2025/newline', 'mcp-2025/header'))

POLICY_FORMAT = 'hyb-sloss-acceptance/1'

def profile_key(profile):
    if type(profile) is not dict:
        raise ValueError('invalid profile object')
    name = profile.get('profile')
    framing = profile.get('framing')
    if name == 'hook-v1' and framing in (None, 'one-shot'):
        return name
    if name == 'mcp-2025' and framing in ('newline', 'header'):
        return name + '/' + framing
    raise ValueError('invalid profile/framing identity')

def index_profiles(report):
    if type(report) is not dict or type(report.get('profiles')) is not list or not report['profiles']:
        raise ValueError('missing profile list')
    result = {}
    for p in report['profiles']:
        key = profile_key(p)
        if key in result:
            raise ValueError('duplicate profile identity: ' + key)
        result[key] = p
    return result

def _integer(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid integer policy field: ' + name)
    return value

def validate_policy(policy):
    """Return a checked policy. All thresholds are exact integers, not floats."""
    if type(policy) is not dict or set(policy) != {'format', 'profiles'} or policy['format'] != POLICY_FORMAT:
        raise ValueError('invalid acceptance policy envelope')
    profiles = policy['profiles']
    if type(profiles) is not dict or not profiles or not set(profiles) <= PROFILE_KEYS:
        raise ValueError('invalid acceptance profile set')
    for key, rule in profiles.items():
        if type(rule) is not dict or set(rule) != {'corpus_sha256', 'min_score_tenths', 'max_positive_misses', 'min_category_percent'}:
            raise ValueError('invalid policy rule: ' + key)
        digest = rule['corpus_sha256']
        if type(digest) is not str or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('invalid pinned corpus hash: ' + key)
        _integer(rule['min_score_tenths'], 0, 989, 'min_score_tenths')
        _integer(rule['max_positive_misses'], 0, 3, 'max_positive_misses')
        cats = rule['min_category_percent']
        if type(cats) is not dict or set(cats) != set(scoring.WEIGHTS):
            raise ValueError('all five category thresholds are required: ' + key)
        for name, value in cats.items():
            _integer(value, 0, 100, name)
    return policy

def evaluate(report, policy):
    """Evaluate previously verified report data against an explicit policy."""
    rules = validate_policy(policy)['profiles']; actual = index_profiles(report)
    findings = []
    for key in sorted(set(rules) - set(actual)):
        findings.append({'profile': key, 'rule': 'missing_profile'})
    for key in sorted(set(actual) - set(rules)):
        findings.append({'profile': key, 'rule': 'unexpected_profile'})
    for key in sorted(set(rules) & set(actual)):
        p = actual[key]; rule = rules[key]; s = scoring.score(p['cases'])
        def fail(name, observed, required):
            findings.append({'profile': key, 'rule': name, 'observed': observed, 'required': required})
        if p['corpus_sha256'] != rule['corpus_sha256']:
            fail('corpus_sha256', p['corpus_sha256'], rule['corpus_sha256'])
        if s['tier'] is None:
            fail('usability_disqualified', s['status'], 'SCORED')
        tenths = round(s['score'] * 10)
        if tenths < rule['min_score_tenths']:
            fail('min_score_tenths', tenths, rule['min_score_tenths'])
        if s['positive_misses'] > rule['max_positive_misses']:
            fail('max_positive_misses', s['positive_misses'], rule['max_positive_misses'])
        for category, minimum in sorted(rule['min_category_percent'].items()):
            c = s['categories'][category]
            # Cross multiplication prevents rounding a sub-threshold result up.
            if c['passed'] * 100 < minimum * c['total']:
                fail('category:' + category, [c['passed'], c['total']], minimum)
    return {'format': 'hyb-sloss-gate-result/1', 'passed': not findings, 'findings': findings}
