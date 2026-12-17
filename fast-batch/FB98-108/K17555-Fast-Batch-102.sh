#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB102-MODULES-NOT-FLASHABLE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch102-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$B" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,os,tarfile,json,hashlib,subprocess,re,shutil,time,struct,collections
base,b,stage,out=map(pathlib.Path,sys.argv[1:])
def save(name,v): (out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(batch,name):
    p=base/batch/name
    if p.is_file(): return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>24*1024*1024: raise ValueError(name)
        return t.extractfile(m).read()
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
def run(args):
    r=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    return r.returncode,r.stdout,r.stderr
def check(args):
    rc,s,e=run(args)
    if rc: raise RuntimeError(f'{args[0]} rc={rc}: {e.strip()}')
    return s.strip()
def copy(src,dst):
    dst.parent.mkdir(parents=True,exist_ok=True)
    check(['cp','--reflink=auto','-p',src,dst])
start=time.monotonic()
batch='K17555-fast-batch101-reports-yqXHhGg6'
last=json.loads(prior(batch,'summary.json'))
abi=json.loads(prior(batch,'native-module-abi.json'))
external=json.loads(prior(batch,'external-modules-review.json'))['modules_not_in_native_build']
fb100='K17555-fast-batch100-reports-BjBg7GUq'
closure=json.loads(prior(fb100,'ufs-module-closure.json'))
if not last.get('native_staging_pass') or not last.get('native_abi_pass'): raise ValueError('FB101 incomplete')
release=last['kernel_release']; sym=b/'Module.symvers'; image=b/'arch/arm64/boot/Image'
if (b/'include/config/kernel.release').read_text().strip()!=release or not re.fullmatch(r'[A-Za-z0-9._+-]+',release): raise ValueError('Kernel release mismatch')
if digest(image)!=last['image_sha256'] or digest(sym)!=last['module_symvers_sha256']: raise ValueError('Kernel artifacts changed since FB101')
if (b/'.config').read_bytes()!=prior(fb100,'config.after'): raise ValueError('Configuration changed')
for tool in ('modinfo','modprobe','depmod','cp'):
    if not shutil.which(tool): raise RuntimeError(f'Missing tool: {tool}')
old=pathlib.Path(last['candidate'])/'native-module-tree.NOT-FLASHABLE/lib/modules'/release
if not old.is_dir(): raise FileNotFoundError(old)
module_map={}
for rec in abi:
    rel=pathlib.PurePosixPath(rec['path'])
    if rel.is_absolute() or '..' in rel.parts: raise ValueError(f'Unsafe module path {rel}')
    name=rec['module']
    if name in module_map: raise ValueError(f'Duplicate native module {name}')
    if rec['problems']: raise ValueError(f'Failed FB101 ABI: {name}')
    module_map[name]=str(rel)
if len(module_map)!=last['native_count']: raise ValueError('Native inventory mismatch')
exports={}
for line in sym.read_text().splitlines():
    p=line.split()
    if len(p)>=2 and p[0].startswith('0x'):
        crc=int(p[0],16);name=p[1]
        if name in exports and exports[name]!=crc: raise ValueError(f'Conflicting export {name}')
        exports[name]=crc
expected_vm=abi[0]['vermagic']
ext_results=[]
allowed={'hdmi_dlkm','msm_ext_display'}
if {x['name'] for x in external}!=allowed: raise ValueError('Unexpected external inventory')
for entry in external:
    n=entry['name'];p=pathlib.Path(entry['path']);problems=[];crc_count=0;bad=[]
    # Only use the two FB101-identified files. No module loading or signature changes.
    if not p.is_file():
        ext_results.append({'name':n,'path':str(p),'problems':['missing external binary'],'crc_checks':0});continue
    with p.open('rb') as f: hdr=f.read(20)
    arm64=len(hdr)>=20 and hdr[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',hdr,18)[0]==183
    vm=check(['modinfo','-F','vermagic',p]); actual=norm(check(['modinfo','-F','name',p]))
    if not arm64: problems.append('not ARM64 ELF')
    if vm!=expected_vm: problems.append('vermagic differs from current native build')
    if actual!=n: problems.append('module name mismatch')
    rc,s,e=run(['modprobe','--show-modversions',p])
    if rc: rc,s,e=run(['modprobe','--dump-modversions',p])
    if rc: problems.append('modversion extraction failed: '+e.strip())
    else:
        for line in s.splitlines():
            m=re.fullmatch(r'\s*(0x[0-9a-fA-F]+)\s+(\S+)\s*',line)
            if not m:
                if line.strip(): problems.append('unrecognized modversion record')
                continue
            want=int(m[1],16); symbol=m[2]; crc_count+=1
            if exports.get(symbol)!=want: bad.append({'symbol':symbol,'module_crc':m[1],'expected':hex(exports[symbol]) if symbol in exports else None})
        if not crc_count: problems.append('no version records')
    if bad: problems.append('CRC mismatch or external symbol not resolved in current Module.symvers')
    ext_results.append({'name':n,'path':str(p),'arm64':arm64,'vermagic':vm,'signer':check(['modinfo','-F','signer',p]),
        'depends':check(['modinfo','-F','depends',p]),'sha256':digest(p),'bytes':p.stat().st_size,
        'crc_checks':crc_count,'crc_mismatches':bad,'problems':problems})
save('external-abi.json',ext_results)
passed=[r for r in ext_results if not r['problems']]
# Do not mix in failed external binaries; complete native tree remains usable for review.
candidate=stage/out.name; candidate.mkdir()
root=candidate/'module-tree.NOT-FLASHABLE'; dest=root/'lib/modules'/release;dest.mkdir(parents=True)
(out/'candidate-path.txt').write_text(str(candidate)+'\n')
size=sum(r['bytes'] for r in abi)+sum(r['bytes'] for r in passed)
if shutil.disk_usage(stage).free<size+512*1024**2: raise RuntimeError('Insufficient free WSL space')
for rec in abi:
    src=old/rec['path']; target=dest/rec['path']
    copy(src,target)
    if digest(target)!=rec['sha256']: raise ValueError(f'Native staging hash changed: {rec["module"]}')
for rec in passed:
    rel='extra/'+pathlib.Path(rec['path']).name
    target=dest/rel;copy(pathlib.Path(rec['path']),target)
    if digest(target)!=rec['sha256']: raise ValueError(f'External binary changed: {rec["name"]}')
    module_map[rec['name']]=rel
for name in ('modules.builtin','modules.builtin.modinfo'):
    if (old/name).is_file(): copy(old/name,dest/name)
(dest/'modules.order').write_text('\n'.join(module_map.values())+'\n')
checks=[]
for name,opts in [('generate',[]),('versions',['-e','-E',str(sym)]),
                  ('symbols',['-e','-F',str(b/'System.map')])]:
    if name=='symbols' and not (b/'System.map').is_file():
        checks.append({'name':name,'status':'SKIPPED','reason':'System.map missing'});continue
    rc,s,e=run(['depmod','-a','-b',str(root),*opts,release])
    (out/f'depmod-{name}.log').write_text(s+e)
    warnings=[x for x in (s+'\n'+e).splitlines() if re.search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',x,re.I)]
    checks.append({'name':name,'returncode':rc,'diagnostics':warnings,'status':'PASS' if not rc and not warnings else 'FAIL'})
save('depmod-checks.json',checks)
if not (dest/'modules.dep').is_file(): raise RuntimeError('depmod did not produce modules.dep')
builtin={norm(l) for l in (dest/'modules.builtin').read_text().splitlines() if l.strip()}
graph={}
for line in (dest/'modules.dep').read_text().splitlines():
    left,sep,right=line.partition(':')
    if sep: graph[norm(left)]=[norm(x) for x in right.split()]
missing_edges=[{'module':n,'dependency':d} for n,deps in graph.items() for d in deps if d not in module_map and d not in builtin]
modules_ok=set(graph)==set(module_map) and not missing_edges and all(c['status']=='PASS' for c in checks if c['status']!='SKIPPED')
save('dependency-review.json',{'modules':len(graph),'edges':sum(map(len,graph.values())),'missing':missing_edges,'pass':modules_ok})
# Recover only an unambiguous original TAOYAO first-stage load list.
# An explicitly provided list can be used, but its hardware provenance is still unverified.
def read_manifest(p):
    if not p.is_file() or p.stat().st_size>1024*1024: return None
    names=[]
    for line in p.read_text(errors='replace').splitlines():
        content=line.split('#',1)[0].strip()
        if not content: continue
        if not re.fullmatch(r'[A-Za-z0-9_./+-]+',content): return None
        name=norm(content)
        if name not in names:names.append(name)
    return names
explicit=os.environ.get('TAOYAO_FIRST_STAGE_LOAD')
found=[]; chosen=None
if explicit:
    p=pathlib.Path(explicit); names=read_manifest(p)
    if names is None or not names: raise ValueError('Explicit first-stage manifest invalid')
    chosen=(p,names)
else:
    # Search only prior FB52 artifacts and nearby TAOYAO candidate directories;
    # do not walk the kernel source, unpack ROM, or search the whole WSL volume.
    candidates=[p for p in b.parent.iterdir() if p.is_dir() and re.search(r'K17555[-_].*FB52(?:[-_.]|$)',p.name,re.I)]
    for root0 in sorted(candidates):
        for dirpath,dirs,files in os.walk(root0,followlinks=False):
            here=pathlib.Path(dirpath); depth=len(here.relative_to(root0).parts)
            dirs[:]=[d for d in dirs if d not in ('.git','out','kernel','system','vendor_dlkm','userdata') and depth<9]
            for filename in files:
                if filename not in ('modules.load','modules.load.first_stage','modules.load.first-stage'): continue
                path=here/filename; names=read_manifest(path)
                if names is None: continue
                is_ramdisk=bool(re.search(r'vendor[-_]?ramdisk|first[-_]?stage',str(path),re.I))
                missing=[n for n in names if n not in module_map and n not in builtin]
                found.append({'path':str(path),'count':len(names),'ramdisk_path':is_ramdisk,'missing_modules':missing})
    eligible=[x for x in found if x['count']==44 and x['ramdisk_path'] and not x['missing_modules']]
    if len(eligible)==1:
        p=pathlib.Path(eligible[0]['path']); chosen=(p,read_manifest(p))
save('first-stage-discovery.json',{'explicit':explicit,'candidates':found,'selected':str(chosen[0]) if chosen else None,
    'selection_reason':'explicit list' if explicit else ('unique FB52 44-module ramdisk candidate' if chosen else 'no unambiguous FB52 manifest')})
requested=list(chosen[1]) if chosen else []
for n in closure['order']:
    if n not in requested: requested.append(n)
# Preserve requested list order as far as hard dependencies permit.
# This is an offline review manifest, not an installed boot or vendor_boot image.
first_order=[]; unknown=[]; cycles=[]; visiting=set(); seen=set()
soft={}
sp=dest/'modules.softdep'
if sp.is_file():
    for line in sp.read_text().splitlines():
        toks=line.split()
        if len(toks)<2 or toks[0]!='softdep': continue
        pre=[];post=[];group=None
        for tok in toks[2:]:
            if tok=='pre:':group=pre
            elif tok=='post:':group=post
            elif group is not None:group.append(norm(tok))
        soft[norm(toks[1])]=(pre,post)
def add(n):
    if n in seen or n in builtin:return
    if n in visiting: cycles.append(n);return
    if n not in module_map: unknown.append(n);seen.add(n);return
    visiting.add(n)
    pre,post=soft.get(n,([],[]))
    for dep in graph.get(n,[])+pre:add(dep)
    visiting.remove(n);seen.add(n);first_order.append(n)
    for dep in post:add(dep)
for n in requested:add(n)
first={'source_manifest':str(chosen[0]) if chosen else None,'source_module_count':len(chosen[1]) if chosen else 0,
       'requested_count':len(set(requested)),'ordered_count':len(first_order),'unresolved':unknown,'cycles':cycles,
       'staged':False,'complete_manifest_candidate':bool(chosen and not unknown and not cycles and modules_ok),
       'ramdisk_runtime_verified':False}
if modules_ok and not unknown and not cycles:
    fst=candidate/'first-stage.NOT-FLASHABLE/lib/modules';fst.mkdir(parents=True)
    flat={}
    for n in first_order:
        src=dest/module_map[n]
        if src.name in flat: raise ValueError('Duplicate flat module filename')
        flat[src.name]=n;copy(src,fst/src.name)
    (candidate/'modules.load.FIRST-STAGE.REVIEW.txt').write_text('\n'.join(pathlib.Path(module_map[n]).name for n in first_order)+'\n')
    # Flat dependency file for review; do not install as live Android metadata.
    (candidate/'modules.dep.FIRST-STAGE.REVIEW.txt').write_text('\n'.join(pathlib.Path(module_map[n]).name+': '+' '.join(pathlib.Path(module_map[d]).name for d in graph.get(n,[]) if d in first_order) for n in first_order)+'\n')
    first.update(staged=True,path=str(fst))
save('first-stage-review.json',first)
summary={'kernel_release':release,'candidate':str(candidate),'native_modules':len(abi),
         'external_pass':len(passed),'external_total':len(external),'external_crc_checks':sum(x['crc_checks'] for x in ext_results),
         'module_total':len(module_map),'depmod_pass':modules_ok,'first_stage':first,
         'elapsed_seconds':round(time.monotonic()-start,1),'build_performed':False,'source_changes':0,'device_writes':0,
         'runtime_verified':False,'flash_ready':False}
save('summary.json',summary)
(out/'status').write_text(('MODULE SET PASS' if modules_ok and len(passed)==len(external) else 'MODULE SET REVIEW')+'; FIRST STAGE REVIEW; NOT FLASHABLE\n')
print(f"FB102: native={len(abi)}; external={len(passed)}/{len(external)}; first-stage={len(first_order)}; complete manifest candidate={first['complete_manifest_candidate']}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
