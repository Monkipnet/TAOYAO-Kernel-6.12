#!/usr/bin/env python3
"""Offline manifest, full ELF modversion, and dependency audit. No module loads."""
import argparse, hashlib, json, re, struct, subprocess
from pathlib import Path

def require(ok,msg):
    if not ok: raise ValueError(msg)
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def canon(n): return Path(n).name.removesuffix('.ko').replace('-','_')
def versions(data):
    require(len(data)>=64 and data[:6]==b'\x7fELF\x02\x01' and data[16:20]==b'\x01\x00\xb7\x00','not ARM64 ET_REL')
    off=struct.unpack_from('<Q',data,40)[0]; ent,n,idx=struct.unpack_from('<HHH',data,58)
    require(ent==64 and 0<idx<n and off+n*ent<=len(data),'invalid section table')
    sh=[struct.unpack_from('<IIQQQQIIQQ',data,off+i*ent) for i in range(n)]
    def payload(s):
        require(s[1]!=8 and s[4]+s[5]<=len(data),'section bounds')
        return data[s[4]:s[4]+s[5]]
    names=payload(sh[idx]); sec={}
    for s in sh:
        require(s[0]<len(names),'invalid section name')
        end=names.find(b'\0',s[0]); require(end>=0,'unterminated section name')
        name=names[s[0]:end].decode('ascii')
        if name in ('__versions','__version_ext_names','__version_ext_crcs'):
            require(name not in sec,'duplicate version section');sec[name]=payload(s)
    basic=sec.get('__versions',b'');en=sec.get('__version_ext_names',b'');ec=sec.get('__version_ext_crcs',b'')
    require(len(basic)%64==0 and len(ec)%4==0 and bool(en)==bool(ec),'invalid version lengths')
    b={};e={}
    for i in range(0,len(basic),64):
        name=basic[i+8:i+64];require(b'\0' in name,'unterminated symbol');name=name.split(b'\0',1)[0].decode('ascii')
        crc=struct.unpack_from('<Q',basic,i)[0];require(name and name not in b and crc<=0xffffffff,'invalid basic record');b[name]=crc
    if en:
        require(en.endswith(b'\0\0') and not en.endswith(b'\0\0\0'),'invalid extended C string terminator');ns=en[:-2].split(b'\0');require(len(ns)==len(ec)//4,'extended count mismatch')
        for i,name in enumerate(ns):
            name=name.decode('ascii');require(name and name not in e,'invalid extended symbol');e[name]=struct.unpack_from('<I',ec,4*i)[0]
    require(bool(b or e) and (not e or all(e.get(k)==v for k,v in b.items())),'empty/conflicting CRC records')
    return b,e

def audit(root,manifest):
    require(manifest.get('flash_ready') is False and manifest.get('modules_linked') is True,'invalid manifest')
    files=manifest['files'];release=manifest['kernelrelease'];require(release.startswith('6.12.96'),'unexpected release')
    for name,row in files.items():
        p=root/name;require(not Path(name).is_absolute() and '..' not in Path(name).parts and p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()),'unsafe path '+name)
        require(p.stat().st_size==row['bytes'] and digest(p)==row['sha256'],'manifest mismatch '+name)
    exports={}
    for line in (root/'Module.symvers').read_text().splitlines():
        a=line.split();require(len(a) in (4,5) and re.fullmatch(r'0x[0-9a-fA-F]{8}',a[0]),'invalid export');v=(int(a[0],16),a[2]);require(a[1] not in exports or exports[a[1]]==v,'conflicting export');exports[a[1]]=v
    builtin=set();builtin_verified=False
    bl=root/'modules.builtin';bm=root/'modules.builtin.modinfo'
    if bl.exists() or bm.exists() or manifest.get('builtin_metadata_included'):
        require('modules.builtin' in files and 'modules.builtin.modinfo' in files,'unmanifested builtin metadata')
        raw=bm.read_bytes();require(raw and raw.endswith(b'\0'),'invalid builtin data');derived=[]
        for record in raw.split(b'\0'):
            m=re.fullmatch(rb'[A-Za-z0-9:_]+\.file=(.*)',record)
            if not m:continue
            for token in m.group(1).split(b' '):
                p=Path(token.decode('utf-8'));require(token and not p.is_absolute() and '..' not in p.parts,'invalid builtin path');name='kernel/'+str(p)+'.ko'
                if not derived or derived[-1]!=name:derived.append(name)
        require(derived and derived==bl.read_text().splitlines(),'builtin derivation mismatch');builtin={canon(p) for p in derived};builtin_verified=True
    rows={};basic_count=extended_count=unique_count=0;bad=[];missing_sections=[]
    for name in sorted(files):
        if not name.endswith('.ko'):continue
        p=root/name;data=p.read_bytes();b,e=versions(data);basic_count+=len(b);extended_count+=len(e);allv={**b,**e};unique_count+=len(allv)
        if not b or not e:missing_sections.append(name)
        def info(field):return subprocess.check_output(['modinfo','-F',field,str(p)],text=True).strip()
        n=canon(info('name'));require(n and n not in rows,'duplicate module name');vm=info('vermagic');require(vm and vm.split()[0]==release and 'modversions' in vm.split(),'bad vermagic '+name)
        for sym,crc in allv.items():
            if sym not in exports or exports[sym][0]!=crc:bad.append({'module':n,'symbol':sym,'crc':hex(crc),'expected':hex(exports[sym][0]) if sym in exports else None})
        soft={'pre':[],'post':[]};mode=None
        for word in info('softdep').split():
            if word in ('pre:','post:'):mode=word[:-1]
            else:require(mode is not None,'invalid softdep');soft[mode].append(canon(word))
        rows[n]={'path':name,'depends':[canon(x) for x in info('depends').split(',') if x],'softdep':soft,'raw_versions':len(allv),'signature_marker':data.endswith(b'~Module signature appended~\n')}
    require(len(rows)==manifest['module_count'] and rows,'module count mismatch')
    unresolved=[];edges={n:set() for n in rows};known=set(rows)|builtin
    for n,r in rows.items():
        for typ,targets in [('hard',r['depends']),('pre',r['softdep']['pre']),('post',r['softdep']['post'])]:
            for t in targets:
                if t not in known:unresolved.append([n,typ,t])
                elif t in rows:
                    if typ=='post':edges[t].add(n)
                    else:edges[n].add(t)
    pending={n:set(v) for n,v in edges.items()};order=[]
    while pending:
        ready=sorted(n for n,v in pending.items() if not v)
        if not ready:break
        order.extend(ready)
        for n in ready:del pending[n]
        for v in pending.values():v.difference_update(ready)
    overlap=sorted(set(rows)&builtin)
    return {'stage':'K009.8.1.15','release':release,'verified_files':len(files),'module_count':len(rows),'exports':len(exports),'basic_records':basic_count,'extended_records':extended_count,'unique_records_per_module_sum':unique_count,'bad_crc_records':bad,'modules_missing_either_version_format':missing_sections,'builtin_verified':builtin_verified,'builtin_external_overlap':overlap,'unresolved_dependencies':unresolved,'blocked_by_cycles_or_downstream':sorted(pending),'raw_signature_markers':sum(r['signature_marker'] for r in rows.values()),'static_gate_pass':not(bad or missing_sections or unresolved or pending or overlap) and builtin_verified,'signature_trust_verified':False,'runtime_verified':False,'flash_ready':False,'modules':rows}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,required=True);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--require-pass',action='store_true');a=p.parse_args();r=audit(a.root,json.loads(a.manifest.read_text()));a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps({k:v for k,v in r.items() if k!='modules'},indent=2));raise SystemExit(1 if a.require_pass and not r['static_gate_pass'] else 0)
