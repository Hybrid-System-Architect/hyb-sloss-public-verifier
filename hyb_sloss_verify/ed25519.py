# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from hashlib import sha512

P = 2**255 - 19

L = 2**252 + 27742317777372353535851937790883648493

D = (-121665 * pow(121666,-1,P)) % P

I = pow(2,(P-1)//4,P)

IDENTITY = (0,1,1,0)

def _add(a,b):
    x1,y1,z1,t1=a; x2,y2,z2,t2=b
    aa=(y1-x1)*(y2-x2)%P; bb=(y1+x1)*(y2+x2)%P
    cc=2*D*t1*t2%P; dd=2*z1*z2%P
    e=(bb-aa)%P; f=(dd-cc)%P; g=(dd+cc)%P; h=(bb+aa)%P
    return e*f%P,g*h%P,f*g%P,e*h%P

def _mul(k,a):
    r=IDENTITY
    while k:
        if k&1:
            r=_add(r,a)
        a=_add(a,a)
        k>>=1
    return r

def _equal(a,b):
    return (a[0]*b[2]-b[0]*a[2])%P==0 and (a[1]*b[2]-b[1]*a[2])%P==0

def _decode(raw):
    if type(raw) is not bytes or len(raw)!=32:
        raise ValueError('invalid point length')
    bits=int.from_bytes(raw,'little'); sign=bits>>255; y=bits&((1<<255)-1)
    if y>=P:
        raise ValueError('noncanonical y')
    yy=y*y%P
    denominator=(D*yy+1)%P
    if not denominator:
        raise ValueError('invalid point denominator')
    x2=(yy-1)*pow(denominator,-1,P)%P
    x=pow(x2,(P+3)//8,P)
    if (x*x-x2)%P:
        x=x*I%P
    if (x*x-x2)%P or (x==0 and sign):
        raise ValueError('invalid point')
    if x%2!=sign:
        x=(-x)%P
    return x,y,1,x*y%P

BASE=_decode(bytes.fromhex('5866666666666666666666666666666666666666666666666666666666666666'))

def _prime(a,nonidentity=True):
    return (not nonidentity or not _equal(a,IDENTITY)) and _equal(_mul(L,a),IDENTITY)

def _hash_scalar(data):
    return int.from_bytes(sha512(data).digest(),'little')%L

def verify(public,message,signature):
    if any(type(v) is not bytes for v in (public,message,signature)) or len(public)!=32 or len(signature)!=64:
        return False
    s=int.from_bytes(signature[32:],'little')
    if s>=L:
        return False
    try:
        A=_decode(public); R=_decode(signature[:32])
        if not _prime(A) or not _prime(R,nonidentity=False):
            return False
        k=_hash_scalar(signature[:32]+public+message)
        return _equal(_mul(s,BASE),_add(R,_mul(k,A)))
    except (ValueError,ArithmeticError):
        return False
