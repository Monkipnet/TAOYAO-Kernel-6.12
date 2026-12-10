#!/usr/bin/env python3
"""Offline RMNET module contract audit for a compiled kernel manifest.

Checks kmod-reported version records (not a complete raw ELF modversion
parser) and parameter objects. Does not open device nodes or load modules.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PATHS = (
    'techpack/datarmnet/rmnet_core.ko',
    'techpack/datarmnet/rmnet_ctl.ko',
    'techpack/datarmnet-ext/shs/rmnet_shs.ko',
    'techpack/datarmnet-ext/offload/rmnet_offload.ko',
)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def verify(root, manifest, rel):
    p = root / rel
    require(p.is_file() and not p.is_symlink() and
            p.resolve().is_relative_to(root.resolve()), 'unsafe/missing ' + rel)
    with p.open('rb') as f:
        sha = hashlib.file_digest(f, 'sha256').hexdigest()
    row = manifest['files'][rel]
    require(sha == row['sha256'] and p.stat().st_size == row['bytes'],
            'manifest mismatch ' + rel)
    return sha

def audit(root, manifest):
    hashes = {p: verify(root, manifest, p)
              for p in ('Module.symvers', '.config', *PATHS)}
    exports = {}
    for line in (root / 'Module.symvers').read_text().splitlines():
        a = line.split()
        require(len(a) >= 4 and a[1] not in exports, 'invalid/duplicate export')
        exports[a[1]] = (int(a[0], 16), a[2])
    modules = {}
    for rel in PATHS:
        p = root / rel
        rows = [l.split() for l in subprocess.check_output(
            ['readelf', '-sW', str(p)], text=True).splitlines()]
        rows = [a for a in rows if len(a) >= 8 and re.fullmatch(r'\d+:', a[0])]
        imports = {a[-1] for a in rows if a[6] == 'UND'}
        parameters = sorted({a[-1][8:] for a in rows
            if a[-1].startswith('__param_') and
            not a[-1].startswith(('__param_str_', '__param_arr_', '__param_ops_'))
            and a[3] == 'OBJECT'})
        versions = []
        for line in subprocess.check_output(
                ['modprobe', '--dump-modversions', str(p)], text=True).splitlines():
            crc, sym = line.split()
            e = exports.get(sym)
            require(e is not None and e[0] == int(crc, 16),
                    'import CRC mismatch ' + rel + ' ' + sym)
            versions.append({'symbol': sym, 'crc': crc, 'provider': e[1]})
        require(bool(versions), 'no kmod version records ' + rel)
        modules[p.stem] = {
            'path': rel,
            'modinfo_parameters': subprocess.check_output(
                ['modinfo', '-F', 'parm', str(p)], text=True).splitlines(),
            'elf_parameter_objects': parameters,
            'version_records': versions,
            'undefined_hook_symbols': sorted(x for x in imports if
                'hook_' in x or x in ('__module_get', 'module_put',
                'synchronize_rcu', 'register_netdevice_notifier',
                'unregister_netdevice_notifier')),
        }
    return {'stage': 'K009.8.1.14', 'verified_files': hashes,
            'modules': modules, 'kmod_crc_record_count':
            sum(len(m['version_records']) for m in modules.values()),
            'complete_extended_crc_audit': False,
            'runtime_verified': False, 'legacy_perf_equivalence_verified': False,
            'flash_ready': False}

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    report = audit(a.root, json.loads(a.manifest.read_text()))
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print('Verified kmod CRC records:', report['kmod_crc_record_count'])
