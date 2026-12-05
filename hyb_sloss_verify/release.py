# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Read-only verification primitives for the public kit."""
from pathlib import PurePosixPath

MAX_FILES = 10000

def _name(name):
    if (not isinstance(name, str) or not name or '\\' in name or ':' in name or
            any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError('invalid release path')
    p = PurePosixPath(name)
    if p.is_absolute() or p.as_posix() != name or any(x in ('', '.', '..') for x in name.split('/')):
        raise ValueError('noncanonical release path: ' + name)
    if any(x.endswith((' ', '.')) for x in p.parts):
        raise ValueError('ambiguous release path: ' + name)
    return name

def _check_names(names):
    if len(names) > MAX_FILES + 1 or len({x.casefold() for x in names}) != len(names):
        raise ValueError('too many files or duplicate/case-colliding paths')
    paths = {name.casefold() for name in names}
    components = {}
    for name in names:
        _name(name)
        parents = [p.as_posix() for p in PurePosixPath(name).parents if p.as_posix() != '.']
        if any(p.casefold() in paths for p in parents):
            raise ValueError('file/directory collision: ' + name)
        for parent in parents:
            previous = components.setdefault(parent.casefold(), parent)
            if previous != parent:
                raise ValueError('case-colliding directory paths: ' + parent)
