# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification CLI. Trust pins must come from an authenticated channel."""
import argparse
from copy import deepcopy
from pathlib import Path
import shutil
import sys
import tempfile
from hyb_sloss_verify import certificate, jcs, portable, proofs, transparency as t

ROOT=Path(__file__).resolve().parent


def emit(value):
    print(jcs.dumps(value).decode('utf-8'))


def selftest():
    v=ROOT/'vectors'; pins=t.read(v/'pins.json'); base=v/'valid_scorecard'
    key=certificate.load_key(base/'issuer.pub'); source=t.read(v/'source_root.json'); seal=t.read(v/'valid_portable_seal.json')
    policy=t.read(v/'witness_policy.json'); proof=t.read(v/'valid_multiproof.json')
    count=0
    def positive(label,fn):
        nonlocal count
        fn(); count+=1; print('PASS positive:',label)
    def negative(label,fn):
        nonlocal count
        try: fn()
        except (ValueError,OSError,TypeError,KeyError): count+=1; print('PASS rejected:',label); return
        raise ValueError('negative control accepted: '+label)
    positive('scorecard and all evidence',lambda: certificate.verify(base/'certificate.json',key))
    positive('portable seal',lambda: portable.verify_seal(seal,source,pins['source_root_sha256'],pins['seal_sha256']))
    positive('selective Merkle multiproof',lambda: proofs.verify(proof,policy,pins['policy_sha256'],pins['checkpoint_sha256']))
    # Verify byte hashes independently as well as the signature and evidence graph.
    if certificate.digest(key)!=pins['issuer_sha256']: raise ValueError('sample issuer pin mismatch')
    count+=1; print('PASS positive: issuer pin')
    negative('wrong issuer',lambda: certificate.verify(base/'certificate.json',bytes(32)))
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'scorecard'; shutil.copytree(base,p)
        env=t.read(p/'certificate.json'); env['signature']=('0' if env['signature'][0]!='0' else '1')+env['signature'][1:]; (p/'certificate.json').write_bytes(jcs.dumps(env))
        negative('tampered scorecard signature',lambda:certificate.verify(p/'certificate.json',key))
        shutil.copyfile(base/'certificate.json',p/'certificate.json'); f=p/'results.json'; f.write_bytes(f.read_bytes()+b' ')
        negative('tampered evidence bytes',lambda:certificate.verify(p/'certificate.json',key))
    bad=deepcopy(seal); bad['old_votes'][0]['signature']='0'*128
    negative('seal signature with recomputed document pin',lambda:portable.verify_seal(bad,source,pins['source_root_sha256'],portable.seal_id(bad)))
    negative('wrong source root pin',lambda:portable.verify_seal(seal,source,'0'*64,pins['seal_sha256']))
    bad=deepcopy(proof); bad['entries'][0]['report_sha256']='0'*64
    negative('tampered Merkle entry',lambda:proofs.verify(bad,policy,pins['policy_sha256'],pins['checkpoint_sha256']))
    negative('wrong checkpoint pin',lambda:proofs.verify(proof,policy,pins['policy_sha256'],'0'*64))
    print(f'PASS: {count} checks (4 positive, 7 negative)'); return 0


def main(argv=None):
    p=argparse.ArgumentParser(prog='verify_hyb_sloss.py'); p.add_argument('--selftest',action='store_true'); sub=p.add_subparsers(dest='action')
    c=sub.add_parser('scorecard'); c.add_argument('certificate',type=Path); c.add_argument('--public-key',type=Path,required=True)
    s=sub.add_parser('seal'); s.add_argument('seal',type=Path); s.add_argument('--source-root',type=Path,required=True); s.add_argument('--source-root-sha256',required=True); s.add_argument('--seal-sha256',required=True)
    m=sub.add_parser('multiproof'); m.add_argument('proof',type=Path); m.add_argument('--witness-policy',type=Path,required=True); m.add_argument('--policy-sha256',required=True); m.add_argument('--checkpoint-sha256',required=True)
    a=p.parse_args(argv)
    try:
        if a.selftest and a.action is None: return selftest()
        if a.selftest or a.action is None: p.error('choose one verification command or --selftest')
        if a.action=='scorecard':
            report=certificate.verify(a.certificate,certificate.load_key(a.public_key)); emit({'passed':True,'report_sha256':certificate.digest(jcs.dumps(report))})
        elif a.action=='seal': emit(portable.verify_seal(t.read(a.seal),t.read(a.source_root),a.source_root_sha256,a.seal_sha256))
        else: emit(proofs.verify(t.read(a.proof),t.read(a.witness_policy),a.policy_sha256,a.checkpoint_sha256))
        return 0
    except (ValueError,OSError,TypeError,KeyError,RuntimeError) as exc: print('ERROR:',exc,file=sys.stderr); return 1

if __name__=='__main__': raise SystemExit(main())
