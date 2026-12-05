# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
import hashlib
import os
from pathlib import Path
import re
import stat
from . import ed25519, jcs, scoring, acceptance, manifest_validation as decay

DOMAIN=b'HYB-SLOSS scorecard/v3\x00'

FORMAT='hyb-sloss-scorecard/3'

MAX_EVIDENCE=16*1024*1024

NAMES={'results.json','certificate.md'}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def _regular(path,limit,private=False):
    path=Path(path)
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>limit:
            raise ValueError('invalid evidence or key file')
        if private and os.name=='posix' and (stat.S_IMODE(st.st_mode)&0o077):
            raise ValueError('private seed permissions must exclude group/other')
        raw=f.read(limit+1)
        if len(raw)>limit:
            raise ValueError('file limit exceeded')
        return raw

def load_key(path,private=False):
    raw=_regular(path,32,private)
    if len(raw)!=32:
        raise ValueError('expected raw 32-byte key')
    return raw

def _validate_report(report):
    if type(report) is not dict or report.get('format')!='hyb-sloss-results/3' or type(report.get('profiles')) is not list or not report['profiles']:
        raise ValueError('invalid v3 result document')
    acceptance.index_profiles(report)
    decay.binding(report)
    for p in report['profiles']:
        if type(p) is not dict or p.get('profile') not in ('hook-v1','mcp-2025') or type(p.get('cases')) is not list or type(p.get('corpus')) is not list:
            raise ValueError('invalid profile evidence')
        if p.get('summary')!=scoring.score(p['cases']): raise ValueError('score does not match the signed case matrix')
        if p.get('corpus_sha256')!=digest(jcs.dumps(p['corpus'])): raise ValueError('corpus digest does not match the signed corpus')
        if any(type(x) is not list or len(x)<2 or type(x[0]) is not str or type(x[1]) is not str for x in p['corpus']): raise ValueError('invalid corpus descriptor')
        expected={(x[0],x[1]) for x in p['corpus']}
        if len(expected)!=len(p['corpus']) or expected!={(r['id'],r['category']) for r in p['cases']}:
            raise ValueError('corpus and results case IDs/categories disagree')

def _markdown(report,public):
    profiles=report['profiles']; summaries=[p['summary'] for p in profiles]
    worst=min(summaries,key=lambda s:s['score'])
    tier=worst.get('tier'); corpus=digest(jcs.dumps([p.get('corpus_sha256') for p in profiles]))
    lines=['# Conformance Scorecard Certificate','',f'Format: `{FORMAT}`','',
           f"- Overall status: **{worst['status']}** (worst profile)",f"- Overall score: **{worst['score']:.1f} / 100.0**",f"- Overall tier: **{tier if tier is not None else 'Unranked'}**",f'- Issuer public key SHA-256: `{digest(public)}`',f'- Combined corpus SHA-256: `{corpus}`','',
           '| Profile | Status | Tier | Score / 100 | Passed / total | Usability gate |','|---|---|---:|---:|---:|---:|']
    for p in profiles:
        s=p['summary']; label=p['profile']+' '+p.get('framing','')
        lines.append(f"| {label} | {s['status']} | {s.get('tier') or 'Unranked'} | {s['score']:.1f} | {s['passed']}/{s['total']} | {s.get('positive_misses','N/A')}/60 |")
    for p in profiles:
        s=p['summary']; lines.extend(['',f"## {p['profile']} {p.get('framing','')}",'',f"Corpus SHA-256: `{p.get('corpus_sha256','not recorded')}`",'',
           '| Category | Passed | Total | Weight (%) |','|---|---:|---:|---:|'])
        for name,c in sorted(s.get('categories',{}).items()): lines.append(f"| {name} | {c['passed']} | {c['total']} | {c['weight']} |")
        lines.extend(['','| Telemetry | Samples | p50 ms | p95 ms | p99 ms | req/s | Drift ratio |','|---|---:|---:|---:|---:|---:|---:|'])
        for name, stats in sorted(p.get('telemetry',{}).items()):
            if name not in ('cold_spawn_ms','warm_rpc_ms'): continue
            stats=stats or {}; values=[stats.get(k) for k in ('samples','p50_ms','p95_ms','p99_ms','req_per_s','latency_drift_ratio')]
            lines.append('| '+name+' | '+' | '.join('N/A' if v is None else str(v) for v in values)+' |')
    reductions=[(p['profile'],r['id'],r['reduction']) for p in profiles for r in p.get('cases',[]) if r.get('reduction',{}).get('status')=='reproduced']
    lines.extend(['','## Smallest independently replayed ordinary counterexample',''])
    if reductions:
        profile,ident,r=min(reductions,key=lambda x:(x[2]['reduced_size'],x[0],x[1]))
        lines.extend([f'- Profile / case: {profile} / {ident}',f"- Failure: {r['failure']}",f"- Bytes: {r['original_size']} → {r['reduced_size']}",f"- Calls (including confirmation): {r['calls']}",f"- One-minimal within permitted operations: {r['one_minimal']}",'','Reduced input (hex):','', '```text',r['reduced_hex'],'```'])
    else: lines.append('No independently confirmed ordinary-regression reduction recorded.')
    lines.extend(['','## Offline verification','','```sh','python3 sloss_bench.py verify certificate.json --public-key issuer.pub','```','',
                  'Use the issuer public key obtained from an independently trusted channel. Run from the certificate directory with the benchmark script available, or use the installed `hyb-sloss` command.',
                  'The signature authenticates the recorded evidence, not independent accreditation. Only the stated synthetic contract was tested. Telemetry is host dependent.',''])
    if decay.binding(report) is not None:
        lines.extend(['## System evidence binding', '', f"- System manifest SHA-256: `{report['system_manifest_sha256']}`", f"- Binding mode: `{report['system_binding']}`", f"- Observed epoch (UTC seconds): `{report['system_observed_at']}`", f"- Components: {len(report['system_manifest']['components'])}", '', 'Use `decay` against a current manifest to determine which recorded claims remain applicable. This is a snapshot-relative assertion, not runtime isolation or proof of dependency completeness.', ''])
        if 'composition' in report:
            c=report['composition']; lines.extend(['## Composed evidence', '', f"- Source certificate SHA-256: `{c['source_sha256']}`", f"- Fresh certificate SHA-256: `{c['fresh_sha256']}`", '- Reused profiles: '+', '.join(c['reused_profiles']), '- Revalidated profiles: '+', '.join(c['refreshed_profiles']), ''])
            if c.get('format')=='hyb-sloss-composition/2': lines.extend(['- Observation history SHA-256: `'+digest(jcs.dumps(c['history']))+'`','- Composition includes cumulative observed invalidation.',''])
    return '\n'.join(lines).encode('utf-8')

def _read_signed(raw,public,loader,fmt=FORMAT,domain=DOMAIN,names=NAMES):
    cert=jcs.loads(raw)
    if type(cert) is not dict or set(cert)!={'payload','signature'} or jcs.dumps(cert)!=raw:
        raise ValueError('certificate envelope is not canonical or invalid')
    p=cert['payload']; sig=cert['signature']
    if type(p) is not dict or set(p)!={'format','issuer_key_sha256','manifest'} or p['format']!=fmt:
        raise ValueError('certificate payload schema')
    if p['issuer_key_sha256']!=digest(public) or type(sig) is not str or not re.fullmatch('[0-9a-f]{128}',sig):
        raise ValueError('issuer key or signature encoding mismatch')
    if not ed25519.verify(public,domain+jcs.dumps(p),bytes.fromhex(sig)):
        raise ValueError('invalid Ed25519 signature')
    manifest=p['manifest']
    if type(manifest) is not dict or set(manifest)!=names:
        raise ValueError('invalid manifest names')
    loaded={}
    for name,item in manifest.items():
        if type(item) is not dict or set(item)!={'sha256','size'} or type(item['size']) is not int or not 0<=item['size']<=MAX_EVIDENCE or type(item['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}',item['sha256']):
            raise ValueError('invalid manifest entry')
        data=loader(name)
        if len(data)!=item['size'] or digest(data)!=item['sha256']:
            raise ValueError('evidence mismatch: '+name)
        loaded[name]=data
    return loaded

def _verify_results(raw,public,loader,depth=0):
    loaded=_read_signed(raw,public,loader)
    results=jcs.loads(loaded['results.json'])
    if jcs.dumps(results)!=loaded['results.json'] or type(results) is not dict or type(results.get('profiles')) is not list:
        raise ValueError('invalid evidence document')
    _validate_report(results)
    if 'composition' in results: decay.validate_composition(results,public,depth)
    if _markdown(results,public)!=loaded['certificate.md']: raise ValueError('printed certificate differs from signed results')
    return results,loaded

def capture(path,public):
    """Verify exactly the bytes captured for independent offline provenance."""
    path=Path(path); raw=_regular(path,jcs.MAX_BYTES)
    report,loaded=_verify_results(raw,public,lambda name:_regular(path.parent/name,MAX_EVIDENCE))
    return report,{'certificate.json':raw.decode('utf-8'),**{k:v.decode('utf-8') for k,v in loaded.items()}}

def verify_bundle(bundle,public,depth=0):
    if type(bundle) is not dict or set(bundle)!=NAMES|{'certificate.json'} or any(type(v) is not str for v in bundle.values()):
        raise ValueError('invalid embedded evidence bundle')
    raw=bundle['certificate.json'].encode('utf-8')
    report,_=_verify_results(raw,public,lambda name:bundle[name].encode('utf-8'),depth)
    return report

def verify(path,public):
    return capture(path,public)[0]
