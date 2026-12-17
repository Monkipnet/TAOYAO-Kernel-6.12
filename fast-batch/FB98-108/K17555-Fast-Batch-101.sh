#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB101-NATIVE-MODULES-NOT-FLASHABLE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch101-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$B" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,os,tarfile,json,hashlib,subprocess,re,shutil,time,concurrent.futures,struct
base,b,stage,out=map(pathlib.Path,sys.argv[1:])
def save(name,v): (out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(name):
    batch='K17555-fast-batch100-reports-BjBg7GUq'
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
start=time.monotonic()
last=json.loads(prior('summary.json')); closure=json.loads(prior('ufs-module-closure.json'))
if last.get('build',{}).get('status')!='PASS' or not last.get('closure_static_pass'):
    raise ValueError('FB100 baseline incomplete')
release=(b/'include/config/kernel.release').read_text().strip()
if release!=last['kernel_release'] or not re.fullmatch(r'[A-Za-z0-9._+-]+',release):
    raise ValueError('Kernel release mismatch')
if (b/'.config').read_bytes()!=prior('config.after'): raise ValueError('Configuration changed after FB100')
image=b/'arch/arm64/boot/Image'
if digest(image)!=last['image_sha256']: raise ValueError('Image changed after FB100')
sym=b/'Module.symvers'; sysmap=b/'System.map'
for tool in ('modinfo','modprobe','depmod','cp'):
    if not shutil.which(tool): raise RuntimeError(f'Missing tool: {tool}')
exports={}
for line in sym.read_text().splitlines():
    p=line.split()
    if len(p)>=2 and p[0].startswith('0x'):
        crc=int(p[0],16); name=p[1]
        if name in exports and exports[name]!=crc: raise ValueError(f'Conflicting export {name}')
        exports[name]=crc
if not exports: raise ValueError('Empty Module.symvers')
modversions=b'CONFIG_MODVERSIONS=y' in (b/'.config').read_bytes().splitlines()
modules={}; order=[]
for line in (b/'modules.order').read_text().splitlines():
    if not line.strip(): continue
    rel=line.strip()
    if rel.endswith('.o'): rel=rel[:-2]+'.ko'
    pp=pathlib.PurePosixPath(rel)
    if not rel.endswith('.ko') or pp.is_absolute() or '..' in pp.parts: raise ValueError(f'Unsafe module path {rel}')
    name=norm(rel)
    if name in modules: raise ValueError(f'Duplicate module {name}')
    if not (b/rel).is_file(): raise FileNotFoundError(b/rel)
    modules[name]=rel; order.append(name)
if len(modules)!=last['native_module_count']: raise ValueError('Native module count changed')
builtin={norm(l) for l in (b/'modules.builtin').read_text().splitlines() if l.strip()}
for name in closure['order']:
    rec=closure['records'][name]
    if modules.get(name)!=rec['path'] or digest(b/modules[name])!=rec['sha256']:
        raise ValueError(f'FB100 module changed: {name}')
size=sum((b/rel).stat().st_size for rel in modules.values())
if shutil.disk_usage(stage).free < size+max(512*1024**2,size//10):
    raise RuntimeError('Insufficient WSL space for isolated module copy')
candidate=stage/out.name
candidate.mkdir()
root=candidate/'native-module-tree.NOT-FLASHABLE'
dest=root/'lib/modules'/release
dest.mkdir(parents=True)
(out/'candidate-path.txt').write_text(str(candidate)+'\n')
# Copy exact unmodified Kbuild modules, no strip/sign changes or source edits.
# Compile-time modversion checks use the CURRENT Module.symvers.
def audit(name):
    rel=modules[name]; p=b/rel
    target=dest/'kernel'/rel
    target.parent.mkdir(parents=True,exist_ok=True)
    check(['cp','--reflink=auto','-p',p,target])
    with target.open('rb') as f: hdr=f.read(20)
    arm64=len(hdr)>=20 and hdr[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',hdr,18)[0]==183
    vm=check(['modinfo','-F','vermagic',target])
    actual=norm(check(['modinfo','-F','name',target]))
    vm_ok=bool(vm and vm.split()[0]==release)
    matches=digest(p)==digest(target)
    problems=[]
    if not arm64: problems.append('not ARM64 ELF')
    if not vm_ok: problems.append('vermagic mismatch')
    if actual!=name: problems.append(f'module name mismatch: {actual}')
    if not matches: problems.append('copy hash mismatch')
    crc_count=0; mismatches=[]
    if modversions:
        rc,s,e=run(['modprobe','--show-modversions',target])
        if rc: rc,s,e=run(['modprobe','--dump-modversions',target])
        if rc: problems.append('modversion extraction failed: '+e.strip())
        else:
            for line in s.splitlines():
                m=re.fullmatch(r'\s*(0x[0-9a-fA-F]+)\s+(\S+)\s*',line)
                if not m:
                    if line.strip(): problems.append('unrecognized modversion record')
                    continue
                want=int(m[1],16); symbol=m[2]; crc_count+=1
                if exports.get(symbol)!=want:
                    mismatches.append({'symbol':symbol,'module_crc':m[1],'expected':hex(exports[symbol]) if symbol in exports else None})
            if not crc_count: problems.append('no version records')
    if mismatches: problems.append('symbol CRC mismatch')
    return {'module':name,'path':'kernel/'+rel,'sha256':digest(target),'bytes':target.stat().st_size,
            'arm64':arm64,'vermagic':vm,'crc_checks':crc_count,'crc_mismatches':mismatches,'problems':problems}
with concurrent.futures.ThreadPoolExecutor(max_workers=min(4,os.cpu_count() or 1)) as pool:
    records=list(pool.map(audit,order))
save('native-module-abi.json',records)
failed=[r['module'] for r in records if r['problems']]
(dest/'modules.order').write_text('\n'.join('kernel/'+modules[n] for n in order)+'\n')
for name in ('modules.builtin','modules.builtin.modinfo'):
    p=b/name
    if p.is_file(): shutil.copy2(p,dest/name)
checks=[]
for name,opts in [('generate',[]),('versions',['-e','-E',str(sym)]),
                  ('symbols',['-e','-F',str(sysmap)])]:
    if name=='symbols' and not sysmap.is_file():
        checks.append({'name':name,'status':'SKIPPED','reason':'System.map missing'});continue
    rc,s,e=run(['depmod','-a','-b',str(root),*opts,release])
    (out/f'depmod-{name}.log').write_text(s+e)
    warnings=[x for x in (s+'\n'+e).splitlines() if re.search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',x,re.I)]
    checks.append({'name':name,'returncode':rc,'diagnostics':warnings,'status':'PASS' if not rc and not warnings else 'FAIL'})
save('depmod-checks.json',checks)
if not (dest/'modules.dep').is_file(): raise RuntimeError('depmod did not produce modules.dep')
graph={}
for line in (dest/'modules.dep').read_text().splitlines():
    left,sep,right=line.partition(':')
    if not sep: continue
    graph[norm(left)]=[norm(x) for x in right.split()]
missing_edges=[{'module':n,'dependency':d} for n,deps in graph.items() for d in deps if d not in modules and d not in builtin]
save('native-dependency-summary.json',{'modules_in_dep':len(graph),'edges':sum(map(len,graph.values())),'missing_dependencies':missing_edges})
# Previous external modules are inventory only; never silently mix old binaries.
old=pathlib.Path(os.environ.get('TAOYAO_STAGED_MODULES','/root/k9355-uz4tr4pw/K17555-FB86-MODULE-SET-NOT-FLASHABLE/K17555-fast-batch86.1-reports-9LKCaTKS/vendor/lib/modules/6.12.96-taoyao'))
external=[]
if old.is_dir():
    external=[{'name':norm(p.name),'path':str(p),'status':'REBUILD_OR_REVALIDATE'} for p in sorted(old.rglob('*.ko')) if norm(p.name) not in modules and norm(p.name) not in builtin]
save('external-modules-review.json',{'previous_stage_exists':old.is_dir(),'modules_not_in_native_build':external,'copied':0})
# UFS additive staging, NOT a complete or bootable first-stage ramdisk.
# Optional existing manifest is read only; preserve its requested module set.
requested=list(closure['order'])
manifest_path=os.environ.get('TAOYAO_FIRST_STAGE_LOAD')
if manifest_path:
    p=pathlib.Path(manifest_path)
    if not p.is_file(): raise FileNotFoundError(p)
    existing=[norm(l.split('#',1)[0].strip()) for l in p.read_text().splitlines() if l.split('#',1)[0].strip()]
    requested=existing+[n for n in requested if n not in existing]
first_order=[]; unknown=[]; cycles=[]; visiting=set(); seen=set()
def add(n):
    if n in seen or n in builtin: return
    if n in visiting: cycles.append(n);return
    if n not in modules: unknown.append(n);seen.add(n);return
    visiting.add(n)
    for dep in graph.get(n,[]): add(dep)
    visiting.remove(n);seen.add(n);first_order.append(n)
for n in requested: add(n)
review={'source_manifest':manifest_path,'ufs_module_count':len(closure['order']),'requested_count':len(set(requested)),
        'ordered_native_count':len(first_order),'unresolved_modules':unknown,'cycles':cycles,
        'complete_first_stage_verified':False,'staged':False}
all_pass=not failed and not missing_edges and set(graph)==set(modules) and all(c['status']=='PASS' for c in checks if c['status']!='SKIPPED')
if all_pass and not unknown and not cycles:
    first=candidate/'first-stage-ufs.NOT-FLASHABLE/lib/modules'
    first.mkdir(parents=True)
    for n in first_order:
        src=dest/'kernel'/modules[n]
        check(['cp','--reflink=auto','-p',src,first/src.name])
    # Deliberately keep planning manifest outside Android's active modules.load.
    (candidate/'modules.load.FIRST-STAGE.REVIEW.txt').write_text('\n'.join(pathlib.Path(modules[n]).name for n in first_order)+'\n')
    review.update(staged=True,path=str(first))
save('first-stage-review.json',review)
summary={'kernel_release':release,'candidate':str(candidate),'image_sha256':last['image_sha256'],
         'module_symvers_sha256':digest(sym),'source_changes':0,'build_performed':False,
         'native_count':len(records),'native_abi_pass':not failed,'abi_failed_modules':failed,
         'crc_checks':sum(r['crc_checks'] for r in records),'modversions_enabled':modversions,
         'depmod_checks':checks,'native_dependency_pass':not missing_edges and set(graph)==set(modules),
         'external_module_candidates':len(external),'external_copied':0,'first_stage':review,
         'native_staging_pass':all_pass,'elapsed_seconds':round(time.monotonic()-start,1),
         'device_writes':0,'runtime_verified':False,'flash_ready':False}
save('summary.json',summary)
(out/'status').write_text(('NATIVE STAGING PASS' if all_pass else 'NATIVE STAGING BLOCKED')+'; FIRST STAGE REVIEW; NOT FLASHABLE\n')
print(f"FB101: native={len(records)}; ABI failures={len(failed)}; CRC={summary['crc_checks']}; early-stage={len(first_order)}; external review={len(external)}")
if not all_pass: raise SystemExit(1)
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
