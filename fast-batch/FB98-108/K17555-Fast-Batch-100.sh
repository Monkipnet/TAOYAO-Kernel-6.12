#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
K=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
MODE=${1:---incremental}
case "$MODE" in --incremental|--audit-only) ;; *) echo "Use --incremental or --audit-only"; exit 2;; esac
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch100-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$K" "$B" "$OUT" "$MODE" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,tarfile,json,re,hashlib,subprocess,os,time,shutil,struct,fnmatch
base,k,b,out=map(pathlib.Path,sys.argv[1:5]); mode=sys.argv[5]
def save(name,v): (out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(name):
    batch='K17555-fast-batch99-reports-TeAFzZLE'
    p=base/batch/name
    if p.is_file(): return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>16*1024*1024: raise ValueError(name)
        return t.extractfile(m).read()
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()
def config(raw):
    result={}
    for line in raw.decode().splitlines():
        m=re.match(r'(CONFIG_\w+)=(.*)',line)
        if m: result[m[1]]=m[2]
        m=re.match(r'# (CONFIG_\w+) is not set',line)
        if m: result[m[1]]='n'
    return result
baseline=json.loads(prior('summary.json'))
if baseline.get('register_match')!='PASS' or not baseline.get('config_mapping_complete'):
    raise ValueError('FB99 incomplete')
cfg=b/'.config'; before=cfg.read_bytes(); cfg0=config(before)
if cfg0.get('CONFIG_ARM64')!='y' or cfg0.get('CONFIG_MODULES')!='y': raise ValueError('Expected ARM64 modular config')
(out/'config.before').write_bytes(before)
prevsha=json.loads(prior('build-artifacts.json'))['config_sha256']
if hashlib.sha256(before).hexdigest()!=prevsha:
    raise ValueError('Active .config differs from FB99; review before incremental build')
# Actual Kbuild, reusing configured output and verified compiler. No clean, no source changes.
llvm=pathlib.Path(os.environ.get('TAOYAO_LLVM','/root/TAOYAO/K010.2-aLXCRp/K009.1.8-source/.k009-toolchain/tc/clang-r536225/bin'))
jobs=max(1,min(8,len(os.sched_getaffinity(0))))
try:
    available=int(re.search(r'^MemAvailable:\s*(\d+)',pathlib.Path('/proc/meminfo').read_text(),re.M)[1])*1024
    jobs=max(1,min(jobs,available//(1536*1024*1024)))
except (OSError,TypeError,AttributeError): pass
if os.environ.get('TAOYAO_JOBS'):
    jobs=int(os.environ['TAOYAO_JOBS'])
    if jobs<1 or jobs>len(os.sched_getaffinity(0)): raise ValueError('Invalid TAOYAO_JOBS')
build={'mode':mode,'jobs':jobs,'status':'SKIPPED','seconds':0}
if mode=='--incremental':
    if not (llvm/'clang').is_file(): raise FileNotFoundError(llvm/'clang')
    if not (k/'Makefile').is_file(): raise FileNotFoundError(k/'Makefile')
    if shutil.disk_usage(b).free<3*1024**3: raise RuntimeError('Less than 3 GiB free in build volume')
    cmd=['make','-C',str(k),'O='+str(b),'ARCH=arm64','LLVM='+str(llvm)+'/',
         'LLVM_IAS=1','-j'+str(jobs),'PAHOLE=/usr/bin/pahole','Image','modules']
    build['command']=cmd
    save('build.json',build)
    start=time.monotonic()
    with (out/'kbuild.log').open('w') as f:
        rc=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT).returncode
    build.update(status='PASS' if rc==0 else 'FAIL',returncode=rc,seconds=round(time.monotonic()-start,1))
    save('build.json',build)
    if rc: raise RuntimeError('Kbuild failed; see kbuild.log')
after=cfg.read_bytes(); cfg1=config(after)
(out/'config.after').write_bytes(after)
changed={s:{'before':cfg0.get(s),'after':cfg1.get(s)} for s in sorted(cfg0.keys()|cfg1.keys()) if cfg0.get(s)!=cfg1.get(s)}
save('config-delta.json',changed)
build['config_bytes_match']=before==after
build['effective_config_match']=not changed
save('build.json',build)
if changed: raise RuntimeError('Kbuild changed effective config; see config-delta.json; no flash-ready result')
image=b/'arch/arm64/boot/Image'
with image.open('rb') as f: header=f.read(64)
if len(header)!=64 or header[56:60]!=b'ARM\x64': raise RuntimeError('Invalid ARM64 Image header')
if not (b/'vmlinux').is_file() or not (b/'Module.symvers').is_file(): raise RuntimeError('Missing kernel link artifacts')
release=(b/'include/config/kernel.release').read_text().strip()
def norm(name):
    return pathlib.PurePosixPath(name).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
def parse_order(path,kind):
    index={}
    for line in path.read_text().splitlines():
        val=line.strip()
        if not val: continue
        if kind=='module' and val.endswith('.o'): val=val[:-2]+'.ko'
        if not val.endswith('.ko'): continue
        name=norm(val)
        if name in index and index[name]!=val: raise ValueError(f'Ambiguous module name {name}')
        index[name]=val
    return index
modules=parse_order(b/'modules.order','module')
builtin=parse_order(b/'modules.builtin','builtin')
missing_native=[p for p in modules.values() if not (b/p).is_file()]
if missing_native: save('missing-native-modules.json',missing_native)
if not shutil.which('modinfo'): raise RuntimeError('modinfo missing (Ubuntu package kmod)')
# Primary UFS-related modules plus prerequisites from actual ELF metadata.
# This is a review plan, not an installed ramdisk or boot instruction.
roots=['qcom_scm','gcc_sc7280','gdsc_regulator','arm_smmu','phy_qcom_ufs',
       'phy_qcom_ufs_qmp_v4_yupik','ufs_qcom','ufshcd_crypto_qti']
records={}; problems=[]; visiting=set(); done=set(); order=[]
def info(path,field):
    result=subprocess.run(['modinfo','-F',field,str(path)],capture_output=True,text=True)
    if result.returncode: raise RuntimeError(f'modinfo {field}: {path}: {result.stderr.strip()}')
    return result.stdout.strip()
def resolve(name):
    name=norm(name)
    if name in done: return
    if name in visiting:
        problems.append({'cycle':name}); return
    if name in builtin:
        records[name]={'kind':'builtin','path':builtin[name]};done.add(name);return
    if name not in modules:
        problems.append({'missing_module':name});done.add(name);return
    p=b/modules[name]
    if not p.is_file():
        problems.append({'missing_file':str(p)});done.add(name);return
    visiting.add(name)
    deps=[norm(x) for x in info(p,'depends').split(',') if x.strip()]
    vermagic=info(p,'vermagic')
    soft=info(p,'softdep')
    aliases=info(p,'alias').splitlines()
    rec={'kind':'module','path':modules[name],'depends':deps,'softdep':soft,'aliases':aliases,
         'vermagic':vermagic,'size':p.stat().st_size,'sha256':digest(p)}
    records[name]=rec
    if not vermagic or vermagic.split()[0]!=release: problems.append({'vermagic_mismatch':name,'value':vermagic})
    pre=[];post=[];group=None
    for tok in soft.split():
        if tok=='pre:': group=pre
        elif tok=='post:': group=post
        elif group is not None: group.append(norm(tok))
    for dep in deps+pre: resolve(dep)
    order.append(name);visiting.remove(name);done.add(name)
    for dep in post: resolve(dep)
for root in roots: resolve(root)
# A symbol dependency alone cannot prove device supplier readiness.
expected={'gcc_sc7280':'qcom,gcc-sc7280','gdsc_regulator':'qcom,gdsc','arm_smmu':'qcom,qsmmu-v500',
          'phy_qcom_ufs_qmp_v4_yupik':'qcom,ufs-phy-qmp-v4-yupik','ufs_qcom':'qcom,ufshc'}
aliases={name:{'compatible':compat,'matching_aliases':[a for a in records.get(name,{}).get('aliases',[]) if a.startswith('of:') and compat in a]} for name,compat in expected.items()}
save('module-alias-review.json',aliases)
save('ufs-module-closure.json',{'roots':roots,'records':records,'order':order,'problems':problems})
(out/'ufs-module-order.REVIEW.txt').write_text('\n'.join(modules[n] for n in order)+'\n')
# Check already staged offline module set and any explicitly specified first-stage directory.
stage=pathlib.Path('/root/k9355-uz4tr4pw/K17555-FB86-MODULE-SET-NOT-FLASHABLE/K17555-fast-batch86.1-reports-9LKCaTKS/vendor/lib/modules/6.12.96-taoyao')
stage=pathlib.Path(os.environ.get('TAOYAO_STAGED_MODULES',str(stage)))
first=os.environ.get('TAOYAO_FIRST_STAGE')
manifest=[]
candidates=[]
if first: candidates.append(('explicit_first_stage',pathlib.Path(first)))
if stage.is_dir(): candidates.append(('previous_vendor_stage',stage))
for kind,root in candidates:
    if not root.is_dir():
        manifest.append({'kind':kind,'path':str(root),'exists':False});continue
    index={}
    for p in root.rglob('*.ko'): index.setdefault(norm(p.name),[]).append(p)
    hashes={name:[{'file':str(p),'matches_current':digest(p)==records[name]['sha256']} for p in index.get(name,[])] for name in order}
    lists=[]
    for p in sorted(root.rglob('modules.load*')):
        if not p.is_file() or p.stat().st_size>1024*1024: continue
        names=[norm(line.split('#',1)[0].strip()) for line in p.read_text(errors='replace').splitlines() if line.split('#',1)[0].strip()]
        lists.append({'file':str(p),'missing_closure_modules':[n for n in order if n not in names],'listed_modules':len(names)})
    manifest.append({'kind':kind,'path':str(root),'exists':True,'module_matches':hashes,'load_lists':lists})
save('early-stage-review.json',manifest)
summary={'build':build,'kernel_release':release,'image_arch':'ARM64','image_bytes':image.stat().st_size,
         'image_sha256':digest(image),'native_module_count':len(modules),'native_module_files_missing':len(missing_native),
         'closure_modules':len(order),'closure_problems':problems,'closure_static_pass':not problems and not missing_native,
         'alias_review':aliases,'first_stage_path_provided':bool(first),'first_stage_runtime_verified':False,
         'actual_manifest_modified':False,'source_changes':0,'flash_ready':False,
         'notes':['Only ELF symbol/soft dependency closure checked; hardware supplier sequencing requires verification.',
                  'Vendor staging is not proof of first-stage ramdisk contents. No device or partition writes.']}
save('summary.json',summary)
(out/'status').write_text('INCREMENTAL ARTIFACT AUDIT COMPLETE; EARLY BOOT REVIEW REQUIRED; NOT FLASHABLE\n')
print(f"FB100: build={build['status']} ({build['seconds']}s); native={len(modules)}; UFS closure={len(order)}; problems={len(problems)}; missing native={len(missing_native)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
