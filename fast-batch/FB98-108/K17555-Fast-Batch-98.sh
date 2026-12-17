#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
K=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch98-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$K" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 8 "$OUT/run.log"; exit 1; }
import pathlib, sys, struct, json, tarfile, hashlib, re
base,k,out=map(pathlib.Path,sys.argv[1:])
def prior(batch,name):
    p=base/batch/name
    if p.is_file(): return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>32*1024*1024: raise ValueError(name)
        return t.extractfile(m).read()
def parse(d):
    magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
    if magic!=0xd00dfeed or total>len(d) or off+sz>total or strings+ss>total:
        raise ValueError('Invalid FDT header')
    pos=off; stack=[]; nodes={}
    while pos<off+sz:
        token=struct.unpack_from('>I',d,pos)[0]; pos+=4
        if token==1:
            end=d.index(b'\0',pos,off+sz); stack.append(d[pos:end].decode())
            pos=(end+4)&~3; nodes['/'.join(stack) or '/']={}
        elif token==2: stack.pop()
        elif token==3:
            n,s=struct.unpack_from('>II',d,pos); pos+=8
            if s>=ss or pos+n>off+sz: raise ValueError('Invalid FDT property')
            end=d.index(b'\0',strings+s,strings+ss)
            key=d[strings+s:end].decode()
            nodes['/'.join(stack) or '/'][key]=d[pos:pos+n]
            pos=(pos+n+3)&~3
        elif token==4: continue
        elif token==9:
            if stack: raise ValueError('Unbalanced FDT')
            return nodes
        else: raise ValueError('Unknown FDT token')
    raise ValueError('Missing FDT end')
def save(name,data): (out/name).write_text(json.dumps(data,indent=2)+'\n')
def fmt(v):
    if not v: return True
    if v.endswith(b'\0') and all(x==0 or 32<=x<127 for x in v):
        return v.rstrip(b'\0').decode().split('\0')
    if len(v)%4==0: return [f'0x{x:08x}' for x in struct.unpack('>'+str(len(v)//4)+'I',v)]
    return v.hex()
def refs(nodes):
    r={}
    for path,props in nodes.items():
        for key in ('phandle','linux,phandle'):
            if key in props:
                v=props[key]
                if v in r and r[v]!=path: raise ValueError('Duplicate phandle')
                r[v]=path
    return r
host='/soc/ufshc@1d84000'
phy='/soc/ufsphy_mem@1d87000'
gcc='/soc/clock-controller@100000'
gdsc='/soc/qcom,gdsc@177004'
smmu='/soc/apps-smmu@15000000'
def snapshot(nodes):
    r=refs(nodes)
    def describe(path):
        if path not in nodes: return None
        p=nodes[path]
        result={key:fmt(v) for key,v in p.items() if key not in ('phandle','linux,phandle')}
        for key,v in p.items():
            if key.endswith('-supply'):
                result[key]={'target':r.get(v),'raw':v.hex()}
        return result
    paths=[host,phy,gcc,gdsc,smmu]
    targets={}
    for path in (host,phy,gdsc):
        for key,v in nodes.get(path,{}).items():
            if key.endswith('-supply') and v in r: targets[r[v]]=describe(r[v])
    consumers=[]
    for path,p in nodes.items():
        for key,v in p.items():
            if key.endswith('-supply') and r.get(v) in (gdsc,smmu):
                consumers.append({'consumer':path,'property':key,'target':r[v]})
    return {'nodes':{p:describe(p) for p in paths},'supply_providers':targets,'consumers':consumers}
files={'native':prior('K17555-fast-batch97-reports-q6mgyv5u','merged.NOT-FLASHABLE.dtb'),
       'stock':prior('K17555-fast-batch90-reports-xolXS2GN','stock-merged.dtb')}
trees={name:parse(d) for name,d in files.items()}
snap={name:snapshot(nodes) for name,nodes in trees.items()}
save('dt-power-comparison.json',snap)
save('input-sha256.json',{name:hashlib.sha256(d).hexdigest() for name,d in files.items()})
for name,nodes in trees.items():
    for path in (host,phy,gcc,gdsc,smmu):
        if path not in nodes: raise ValueError(f'{name}: missing {path}')
    if snap[name]['nodes'][host].get('vdd-hba-supply',{}).get('target')!=gdsc:
        raise ValueError(f'{name}: unexpected vdd-hba provider')
if snap['native']['nodes'][host].get('depends-on-supply',{}).get('target')!=smmu:
    raise ValueError('Native dependency differs from FB97')
gdsc_properties_match=snap['native']['nodes'][gdsc]==snap['stock']['nodes'][gdsc]
if 'depends-on-supply' in trees['stock'][host]:
    raise ValueError('Stock dependency differs from FB97')
# Source evidence only; do not modify device tree or alter regulator ownership.
if not (k/'Makefile').is_file(): raise FileNotFoundError(f'Kernel source missing: {k}')
groups={
 'gdsc':(['drivers/clk/qcom','drivers/regulator','Documentation/devicetree/bindings/regulator','Documentation/devicetree/bindings/power'],
 r'GCC_UFS_PHY_GDSC|gcc_ufs_phy_gdsc|qcom,gdsc|qcom,gdsc-v2|0x177004'),
 'ufs':(['drivers/ufs','drivers/phy/qualcomm','Documentation/devicetree/bindings/ufs'],
 r'vdd-hba|vdd_hba|devm_regulator_get|regulator_enable|regulator_disable'),
 'dependency':(['drivers/base','drivers/of','drivers/iommu','drivers/regulator','drivers/ufs','Documentation/devicetree/bindings'],
 r'depends-on-supply|parse_suffix_prop|supplier_bindings|parse_regulator|fw_devlink'),
 'dts':(['arch/arm64/boot/dts/vendor/qcom'],
 r'gdsc@177004|depends-on-supply|vdd-hba-supply|gcc_ufs_phy_gdsc')
}
# Include compatible strings of the exact GDSC node (native and stock).
compat=set()
for nodes in trees.values():
    compat.update(x.decode() for x in nodes[gdsc].get('compatible',b'').split(b'\0') if x)
if compat:
    dirs,pat=groups['gdsc']
    groups['gdsc']=(dirs,pat+'|'+ '|'.join(re.escape(x) for x in sorted(compat)))
counts={}
for label,(dirs,pattern) in groups.items():
    regex=re.compile(pattern); n=0; missing=[]
    with (out/(label+'-source-evidence.txt')).open('w') as f:
        for directory in dirs:
            folder=k/directory
            if not folder.is_dir(): missing.append(directory); continue
            for p in sorted(folder.rglob('*')):
                if not p.is_file() or p.suffix not in ('.c','.h','.dts','.dtsi','.yaml','.txt'): continue
                try: lines=p.read_text(errors='replace').splitlines()
                except OSError as e: f.write(f'READ ERROR {p}: {e}\n'); continue
                matches={i for i,line in enumerate(lines) if regex.search(line)}
                if not matches: continue
                n+=len(matches)
                context={j for i in matches for j in range(max(0,i-3),min(len(lines),i+4))}
                for i in sorted(context): f.write(f'{p.relative_to(k)}:{i+1}: {lines[i]}\n')
        for d in missing: f.write(f'MISSING DIRECTORY: {d}\n')
    counts[label]={'matches':n,'missing_directories':missing}
# Capture active driver tables and local config without touching build products.
for relative in ('drivers/clk/qcom/gcc-sc7280.c','drivers/clk/qcom/gcc-yupik.c',
                 'include/dt-bindings/clock/qcom,gcc-sc7280.h','include/dt-bindings/clock/qcom,gcc-yupik.h'):
    p=k/relative
    if p.is_file():
        lines=p.read_text(errors='replace').splitlines()
        hits=[i for i,l in enumerate(lines) if re.search(r'UFS_PHY_GDSC|gcc_ufs_phy_gdsc|\.gdscr|GCC_UFS_PHY_BCR',l)]
        keep={j for i in hits for j in range(max(0,i-2),min(len(lines),i+13))}
        (out/(p.name+'.evidence.txt')).write_text('\n'.join(f'{i+1}: {lines[i]}' for i in sorted(keep))+'\n')
summary={'archive_comparison':'PASS','gdsc_compatible':sorted(compat),
         'vdd_hba_provider_match':True,'gdsc_properties_match':gdsc_properties_match,'native_dependency_only':True,
         'source_scan':counts,'source_scan_complete':not any(g['missing_directories'] for g in counts.values()),'source_changes':0,'build_performed':False,
         'gdsc_driver_ownership':'REVIEW_REQUIRED','dependency_semantics':'REVIEW_REQUIRED',
         'hardware_verified':False,'flash_ready':False}
save('summary.json',summary)
(out/'status').write_text('STATIC COMPARISON PASS; GDSC/DEPENDENCY REVIEW REQUIRED; NOT FLASHABLE\n')
PY
echo 'FB98: static comparison PASS; GDSC/dependency review required; NOT FLASHABLE'
