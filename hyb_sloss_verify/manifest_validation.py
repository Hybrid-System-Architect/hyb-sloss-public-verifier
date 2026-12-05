# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from collections import defaultdict, deque
from copy import deepcopy
from fractions import Fraction
import hashlib
from pathlib import Path
import re
import time
from . import acceptance, jcs, scoring, release

FORMAT = 'hyb-sloss-manifest/1'

RESULT_FORMAT = 'hyb-sloss-decay/1'

PROFILES = tuple(sorted(acceptance.PROFILE_KEYS))

CATEGORIES = tuple(sorted(scoring.WEIGHTS))

CLAIMS = tuple(f'{p}:{c}' for p in PROFILES for c in CATEGORIES)

CLAIM_SET = frozenset(CLAIMS)

KINDS = frozenset(('python', 'module', 'executable', 'config', 'policy', 'mcp-server', 'data', 'other', 'documentation'))

LIMIT = 2048

MAX_INTEGER = 2**53 - 1

REQUIRED = frozenset(('id', 'kind', 'sha256', 'bytes', 'depends_on', 'affects'))

WINDOW = frozenset(('epoch', 'max_age_seconds'))

BINDING_FIELDS = frozenset(('system_manifest', 'system_manifest_sha256', 'system_observed_at', 'system_binding'))

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def integer(value, low=0, high=MAX_INTEGER):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid bounded integer')
    return value

def timestamp(value=None):
    return integer(int(time.time()) if value is None else value)

def doc_path(name):
    p = Path(name)
    lower = p.name.lower()
    return (len(p.parts) == 1 and (lower in ('license', 'copying', 'notice') or
            lower in ('readme.md', 'readme.rst', 'readme.txt', 'changelog.md', 'commercial_license.md'))) or (
                p.parts[0] == 'docs' and p.suffix.lower() in ('.md', '.rst', '.txt'))

def _ordered_strings(values, allowed=None):
    if type(values) is not list or not all(type(v) is str for v in values) or len(set(values)) != len(values):
        raise ValueError('invalid or duplicate graph references')
    if values != sorted(values) or (allowed is not None and not set(values) <= allowed):
        raise ValueError('unsorted or unknown graph references')
    return values

def validate_manifest(value):
    """Reject noncanonical semantic ordering, invalid edges and cyclic graphs."""
    if type(value) is not dict or set(value) != {'format', 'components'} or value['format'] != FORMAT:
        raise ValueError('invalid system manifest envelope')
    components = value['components']
    if type(components) is not list or not 0 < len(components) <= LIMIT:
        raise ValueError('empty or oversized component set')
    ids = []
    for c in components:
        if type(c) is not dict or frozenset(c) not in (REQUIRED, REQUIRED | WINDOW):
            raise ValueError('invalid component fields')
        if type(c['id']) is not str or len(c['id']) > 1024:
            raise ValueError('invalid component ID')
        release._name(c['id']); ids.append(c['id'])
        if type(c['kind']) is not str or c['kind'] not in KINDS:
            raise ValueError('unknown component kind')
        if c['kind'] == 'documentation' and not doc_path(c['id']):
            raise ValueError('documentation kind restricted to documentation paths')
        if type(c['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', c['sha256']):
            raise ValueError('invalid component SHA-256')
        integer(c['bytes']); _ordered_strings(c['depends_on']); _ordered_strings(c['affects'], CLAIM_SET)
        if WINDOW <= c.keys():
            integer(c['epoch']); integer(c['max_age_seconds'], 1)
            if c['epoch'] + c['max_age_seconds'] > MAX_INTEGER:
                raise ValueError('expiry exceeds exact integer range')
    _ordered_strings(ids); release._check_names(ids)
    nodes = {c['id']: c for c in components}
    children = defaultdict(list); indegree = {}
    for name, c in nodes.items():
        indegree[name] = len(c['depends_on'])
        if not set(c['depends_on']) <= nodes.keys():
            raise ValueError('unknown dependency')
        for dep in c['depends_on']:
            children[dep].append(name)
    queue = deque(n for n in ids if not indegree[n]); seen = 0
    while queue:
        node = queue.popleft(); seen += 1
        for child in children[node]:
            indegree[child] -= 1
            if not indegree[child]: queue.append(child)
    if seen != len(nodes):
        raise ValueError('cyclic system dependency graph')
    return value

def manifest_hash(value):
    return sha(jcs.dumps(validate_manifest(value)))

def _claims_for(profile):
    return [f'{profile}:{c}' for c in CATEGORIES]

def binding(report):
    """Return bound manifest or None. Reject partial or inconsistent binding."""
    present = BINDING_FIELDS & report.keys()
    if not present: return None
    if present != BINDING_FIELDS: raise ValueError('partial system manifest binding')
    value = validate_manifest(report['system_manifest'])
    if report['system_manifest_sha256'] != manifest_hash(value): raise ValueError('system manifest digest mismatch')
    observed = integer(report['system_observed_at'])
    if report['system_binding'] not in ('checkout-snapshot', 'declared-manifest'):
        raise ValueError('invalid system binding mode')
    if any(c.get('epoch', 0) > observed for c in value['components']):
        raise ValueError('component epoch after measurement')
    return value

def bind(report, value, observed, mode):
    report.update(system_manifest=value, system_manifest_sha256=manifest_hash(value),
                  system_observed_at=timestamp(observed), system_binding=mode)
    binding(report)
    return report

class Graph:
    """Reverse BFS per claim; paths are shortest in one actual snapshot only."""
    def __init__(self, value, additions=()):
        self.nodes = {c['id']:c for c in validate_manifest(value)['components']}
        self.forward = {n:set() for n in self.nodes}; self.reverse = defaultdict(set); self.implicit=set()
        # Typed vertex tuples prevent component names colliding with claim labels.
        for name,c in self.nodes.items():
            for dep in c['depends_on']: self.forward[dep].add(name)
            for claim in c['affects']: self.reverse[('claim',claim)].add(('component',name))
        for name,children in self.forward.items():
            for child in children: self.reverse[('component',child)].add(('component',name))
        self.paths = self._paths()
        # An orphan runtime node cannot be silently unmonitored, including an
        # added node with an empty affects list. Documentation may be isolated.
        reached = set().union(*(set(paths) for paths in self.paths.values()))
        if any(n not in reached and c['kind'] != 'documentation' for n,c in self.nodes.items()):
            for name,c in self.nodes.items():
                if name not in reached and c['kind'] != 'documentation':
                    for claim in CLAIMS:
                        self.reverse[('claim',claim)].add(('component',name)); self.implicit.add((name,claim))
            self.paths = self._paths()
        # A new executable is a new boundary surface, not just a new hash.
        # Expand only missing category edges for the profiles it can touch.
        expanded=False
        for name,c in self.nodes.items():
            if c['kind']=='mcp-server' or (name in additions and c['kind'] in ('python','module','executable')):
                profiles={claim.split(':',1)[0] for claim,paths in self.paths.items() if name in paths}
                if c['kind']=='mcp-server': profiles.update(p for p in PROFILES if p.startswith('mcp-'))
                for p in profiles:
                    for claim in _claims_for(p):
                        if name not in self.paths[claim]:
                            self.reverse[('claim',claim)].add(('component',name)); self.implicit.add((name,claim)); expanded=True
        if expanded: self.paths=self._paths()

    def _paths(self):
        result = {}
        for claim in CLAIMS:
            target = ('claim',claim); next_hop = {target:None}; queue = deque([target])
            while queue:
                vertex = queue.popleft()
                for prev in sorted(self.reverse[vertex]):
                    if prev not in next_hop:
                        next_hop[prev] = vertex; queue.append(prev)
            result[claim] = {v[1]:next_hop[v] for v in next_hop if v[0]=='component'}
        return result

    def path(self, claim, origin):
        hops=self.paths[claim]
        if origin not in hops: return None
        path=[origin]; vertex=hops[origin]
        while vertex[0]=='component':
            path.append(vertex[1]); vertex=hops[vertex[1]]
        return path+[vertex[1]]

def fraction_text(q):
    return f'{q.numerator}/{q.denominator}'

def exact_score_tenths(rows):
    """Certify the rounded-down nonlinear score using rational exp intervals."""
    summary = scoring.score(rows)
    if summary['positive_misses'] > 3: return 0
    q = Fraction(summary['quality_fraction']); x = Fraction(41,10)*q*q
    if not x: return 0
    total=term=Fraction(1)
    # e^x lies in [total, total + next/(1-x/(n+2))] for n+2>x.
    for n in range(1, 256):
        term *= x/n; total += term
        if n+2 <= x: continue
        tail = term*x/(n+1)/(1-x/(n+2))
        lo = 990*(1-1/total); hi = 990*(1-1/(total+tail))
        a,b = lo.numerator//lo.denominator, hi.numerator//hi.denominator
        if a == b: return a
    raise ValueError('could not certify score rounding within rational budget')

def _score_text(tenths): return f'{tenths//10}.{tenths%10}'

def _expired(component, at):
    return 'epoch' in component and at >= component['epoch'] + component['max_age_seconds']

def _changes(old, new, at):
    result = []
    for name in sorted(old.keys() | new.keys()):
        a,b = old.get(name),new.get(name)
        if a is None: status = 'ADDED'
        elif b is None: status = 'REMOVED'
        elif a != b: status = 'MODIFIED'
        else: status = 'UNCHANGED'
        expired = bool(a is not None and _expired(a, at) or b is not None and _expired(b, at))
        if status == 'UNCHANGED' and expired: status='EXPIRED_WINDOW'
        result.append({'id':name,'status':status,'expired_window':expired})
    return result

def _path_choice(a,b,claim,origin):
    candidates = [(len(path), tuple(path), label) for label,g in (('S0',a),('S1',b))
                  if (path:=g.path(claim,origin)) is not None]
    if not candidates: return None
    _, path, label=min(candidates)
    graph=a if label=='S0' else b
    return {'snapshot':label,'path':list(path),'terminal_edge':'conservative-boundary' if (path[-2],claim) in graph.implicit else 'declared'}

def blast_radius(value, profiles=PROFILES):
    graph=Graph(value); keys=tuple(sorted(profiles))
    if not keys or len(set(keys))!=len(keys) or not set(keys)<=set(PROFILES): raise ValueError('invalid blast-radius profile set')
    rows=[]
    for name in graph.nodes:
        categories={p:[c for c in CATEGORIES if name in graph.paths[f'{p}:{c}']] for p in keys}
        weights={p:sum(scoring.WEIGHTS[c] for c in cs) for p,cs in categories.items()}
        weight=sum(weights.values())
        rows.append({'id':name,'weight_points':weight,'weight_fraction':fraction_text(Fraction(weight,100*len(keys))),
                     'profiles':{p:categories[p] for p in keys if categories[p]},'profile_weights':weights})
    return sorted(rows,key=lambda row:(-row['weight_points'],row['id']))

def calculate(report, current, at, policy=None):
    """Compute retention from already authenticated evidence. No floats in output."""
    old=binding(report); current=validate_manifest(current); at=timestamp(at)
    if any(c.get('epoch',0)>at for c in current['components']): raise ValueError('current component epoch in future')
    actual=acceptance.index_profiles(report); keys=tuple(sorted(actual))
    if old is not None and at < report['system_observed_at']: raise ValueError('evaluation predates source measurement')
    g0=Graph(old) if old is not None else None
    additions={c['id'] for c in current['components']} - g0.nodes.keys() if g0 else set()
    g1=Graph(current,additions)
    changes=_changes(g0.nodes,g1.nodes,at) if g0 else []
    changed=[c for c in changes if c['status']!='UNCHANGED']
    details={}; conservative={'profiles':deepcopy(report['profiles'])}; invalid_weight=unbound_weight=0; plan=[]; score_min=989
    for p in keys:
        claims={}; categories=actual[p]['summary']['categories']
        for category in CATEGORIES:
            claim=f'{p}:{category}'; causes=[]; shortest=None
            if g0 and g0.paths[claim]:
                for row in changed:
                    path=_path_choice(g0,g1,claim,row['id'])
                    if path:
                        cause={'origin':row['id'],'change':row['status'],**path}
                        causes.append({'origin':row['id'],'change':row['status']})
                        rank=lambda c:(len(c['path']),c['path'],c['snapshot'])
                        if shortest is None or rank(cause)<rank(shortest): shortest=cause
                if causes: status='INVALIDATED'
                elif not g1.paths[claim]: status='INVALIDATED' # defensive: removed bindings cannot pass
                else: status='VALID'
            else: status='UNBOUND'
            weight=scoring.WEIGHTS[category]
            if status=='INVALIDATED': invalid_weight+=weight
            if status=='UNBOUND': unbound_weight+=weight
            claims[category]={'status':status,'weight':weight,'retained_passed':categories[category]['passed'] if status=='VALID' else 0,
                              'total':categories[category]['total'],'causes':causes,'shortest_path':shortest}
        pcopy=next(x for x in conservative['profiles'] if acceptance.profile_key(x)==p)
        for row in pcopy['cases']:
            if claims[row['category']]['status']!='VALID': row.update(passed=False,failure='evidence-not-retained')
        pcopy['summary']=scoring.score(pcopy['cases']); floor=exact_score_tenths(pcopy['cases']); score_min=min(score_min,floor)
        statuses={c['status'] for c in claims.values()}
        status='INVALIDATED' if 'INVALIDATED' in statuses else 'UNBOUND' if 'UNBOUND' in statuses else 'VALID'
        if status!='VALID': plan.append(p)
        details[p]={'status':status,'categories':claims,'retained_score_floor':_score_text(floor),'retained_score_tenths':floor,
                    'invalidated_weight':sum(c['weight'] for c in claims.values() if c['status']=='INVALIDATED'),
                    'unbound_weight':sum(c['weight'] for c in claims.values() if c['status']=='UNBOUND')}
    policy_result=None
    if policy is not None:
        policy_result=acceptance.evaluate(conservative,policy)
        # Replace score threshold findings with the exact rational floor.
        findings=[f for f in policy_result['findings'] if f['rule']!='min_score_tenths']
        for p,rule in sorted(policy['profiles'].items()):
            if p in details and details[p]['retained_score_tenths']<rule['min_score_tenths']:
                findings.append({'profile':p,'rule':'min_score_tenths','observed':details[p]['retained_score_tenths'],'required':rule['min_score_tenths']})
        policy_result={'format':policy_result['format'],'passed':not findings,'findings':findings}
    passed=not plan and (policy_result is None or policy_result['passed'])
    return {'format':RESULT_FORMAT,'status':'VALID' if passed else 'RECERTIFICATION_REQUIRED','passed':passed,
            'evaluated_at':at,'source_manifest_sha256':None if old is None else manifest_hash(old),'current_manifest_sha256':manifest_hash(current),
            'binding_mode':report.get('system_binding'),'changes':changes,'profiles':details,
            'retained_score_floor':_score_text(score_min),'retained_score_tenths':score_min,
            'invalidated_weight_fraction':fraction_text(Fraction(invalid_weight,100*len(keys))),
            'unbound_weight_fraction':fraction_text(Fraction(unbound_weight,100*len(keys))),
            'minimal_recertification_plan':plan,'policy_result':policy_result,'policy_only_failure':not plan and policy_result is not None and not policy_result['passed'],'blast_radius':blast_radius(current,keys)}

MAX_COMPOSITION_DEPTH = 3

def _bundle_hash(bundle): return sha(bundle['certificate.json'].encode('utf-8'))

def _same_contract(a,b):
    for field in ('corpus_sha256','corpus','scope','capabilities'):
        if a.get(field)!=b.get(field): raise ValueError('recertification contract mismatch: '+field)

def _compose(source, fresh, source_bundle, fresh_bundle, current, at, history=None):
    if binding(source) is None or binding(fresh) is None:
        raise ValueError('recertification requires both source and fresh bound evidence')
    if fresh.get('composition') is not None:
        raise ValueError('fresh evidence must be a direct measurement')
    if source['system_binding'] != fresh['system_binding']:
        raise ValueError('recertification binding mode mismatch')
    for field in ('seed','target_kind'):
        if source.get(field)!=fresh.get(field): raise ValueError('recertification report contract mismatch: '+field)
    if fresh['system_observed_at'] < source['system_observed_at']:
        raise ValueError('fresh measurement predates source')
    if fresh['system_manifest_sha256'] != manifest_hash(current):
        raise ValueError('fresh evidence is not bound to the current manifest')
    if history is None:
        retention=calculate(source,current,at)
    else:
        from . import continuity
        last=continuity.validate_history(history)['observations'][-1]
        if last['manifest'] != current: raise ValueError('history endpoint differs from current manifest')
        if fresh['system_observed_at'] < last['observed_at']:
            raise ValueError('fresh measurement predates last history observation')
        retention=continuity.evaluate(source,history,at=at)
    required=retention['minimal_recertification_plan']
    a,b=acceptance.index_profiles(source),acceptance.index_profiles(fresh)
    if not required or set(required)!=set(b): raise ValueError('fresh profiles must exactly match nonempty recertification plan')
    if any(type(p.get('capabilities')) is not dict or not p['capabilities'] or p['capabilities'].get('observed') is False for p in list(a.values())+list(b.values())):
        raise ValueError('recertification requires recorded capabilities for all parent profiles')
    if not calculate(fresh,current,at)['passed']: raise ValueError('fresh evidence is expired or unbound')
    for p in required: _same_contract(a[p],b[p])
    # A retained profile is copied verbatim; no new observation is invented.
    # Both graph versions were checked by calculate, including membership and topology.
    reused=sorted(set(a)-set(b)); result=deepcopy(source)
    result.pop('composition',None)
    result['profiles']=[deepcopy(b.get(acceptance.profile_key(p),p)) for p in source['profiles']]
    bind(result,deepcopy(current),fresh['system_observed_at'],fresh['system_binding'])
    result['composition']={'format':'hyb-sloss-composition/1','evaluated_at':at,
                           'source_sha256':_bundle_hash(source_bundle),'fresh_sha256':_bundle_hash(fresh_bundle),
                           'reused_profiles':reused,'refreshed_profiles':required,
                           'source':source_bundle,'fresh':fresh_bundle}
    if history is not None:
        result['composition'].update(format='hyb-sloss-composition/2', history=deepcopy(history))
    return result

def validate_composition(report,public,depth=0):
    from . import certificate
    if depth>=MAX_COMPOSITION_DEPTH: raise ValueError('composition chain depth limit')
    c=report['composition']; fields={'format','evaluated_at','source_sha256','fresh_sha256','reused_profiles','refreshed_profiles','source','fresh'}
    if type(c) is not dict or c.get('format') not in ('hyb-sloss-composition/1','hyb-sloss-composition/2'):
        raise ValueError('invalid composition envelope')
    if c['format']=='hyb-sloss-composition/2': fields.add('history')
    if set(c)!=fields: raise ValueError('invalid composition envelope')
    a=certificate.verify_bundle(c['source'],public,depth+1); b=certificate.verify_bundle(c['fresh'],public,depth+1)
    expected=_compose(a,b,c['source'],c['fresh'],binding(report),integer(c['evaluated_at']),c.get('history'))
    if jcs.dumps(expected)!=jcs.dumps(report): raise ValueError('composed evidence does not match independently verified parents')
