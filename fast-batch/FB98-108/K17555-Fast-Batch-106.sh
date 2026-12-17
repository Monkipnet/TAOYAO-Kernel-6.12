#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB106-RAMDISK-NOT-FLASHABLE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch106-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$B" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,os,tarfile,json,hashlib,subprocess,re,shutil,time,stat
base,b,stage,out=map(pathlib.Path,sys.argv[1:])
def save(name,v):(out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(batch,name):
    p=base/batch/name
    if p.is_file():return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>24*1024*1024:raise ValueError(name)
        return t.extractfile(m).read()
def j(batch,name):return json.loads(prior(batch,name))
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
def run(args):
    r=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    return r.returncode,r.stdout,r.stderr
def copy(src,dst):
    dst.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(['cp','--reflink=auto','-p',str(src),str(dst)],check=True)
start=time.monotonic()
fb105='K17555-fast-batch105-reports-37KTxRKl'
fb103='K17555-fast-batch103-reports-etBhAfXY'
fb101='K17555-fast-batch101-reports-yqXHhGg6'
fb100='K17555-fast-batch100-reports-BjBg7GUq'
last=j(fb105,'summary.json');full=j(fb103,'summary.json');build=j(fb101,'summary.json')
if last['dt_unresolved_nodes'] or last['dt_ambiguous_nodes'] or last['native_dt_issues'] or last['module_cycles'] or last['unknown_module_names'] or not full['depmod_pass']:
    raise ValueError('FB105/FB103 baseline incomplete')
if digest(b/'arch/arm64/boot/Image')!=build['image_sha256'] or digest(b/'Module.symvers')!=build['module_symvers_sha256'] or (b/'.config').read_bytes()!=prior(fb100,'config.after'):
    raise ValueError('Kernel build changed since FB105')
release=last['kernel_release']
if not re.fullmatch(r'[A-Za-z0-9._+-]+',release):raise ValueError('Invalid kernel release')
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
old=pathlib.Path(last['candidate'])/'first-stage-suppliers.NOT-FLASHABLE/lib/modules'
if not tree.is_dir() or not old.is_dir():raise FileNotFoundError('FB103 or FB105 staging directory missing')
records=j(fb105,'first-stage-module-inventory.json');modules={r['module']:r for r in records}
if len(modules)!=last['first_stage_candidate_modules'] or len(modules)!=len(records):raise ValueError('FB105 inventory mismatch')
builtin={norm(l) for l in (tree/'modules.builtin').read_text().splitlines() if l.strip()}
full_graph={};full_paths={}
for line in (tree/'modules.dep').read_text().splitlines():
    l,sep,r=line.partition(':')
    if sep:full_graph[norm(l)]=[norm(x) for x in r.split()];full_paths[norm(l)]=l
hard={n:[d for d in full_graph[n] if d not in builtin] for n in modules}
missing=[{'module':n,'dependency':d} for n,deps in hard.items() for d in deps if d not in modules]
if missing:save('missing-closure.json',missing);raise ValueError('Incomplete kernel hard dependencies')
# Put suppliers before consumers where compatible with actual hard dependencies.
# Keep cycles as explicit deferred-probe evidence; do not change DT or any driver.
mapping=j(fb105,'dt-driver-mapping.json')
dt=j(fb105,'dt-supplier-graph.json')['native']
def resolved_node(path):
    if path in mapping and mapping[path]['selected_module']:return mapping[path]['selected_module']
    while path!='/':
        path=path.rsplit('/',1)[0] or '/'
        if path in mapping and mapping[path]['selected_module']:return mapping[path]['selected_module']
    return None
deps={n:set(v) for n,v in hard.items()}
def reaches(a,z,seen=None):
    if a==z:return True
    seen=set() if seen is None else seen
    if a in seen:return False
    seen.add(a)
    return any(reaches(x,z,seen) for x in deps.get(a,()))
soft=[]
if (tree/'modules.softdep').is_file():
    for line in (tree/'modules.softdep').read_text().splitlines():
        p=line.split()
        if len(p)<2 or p[0]!='softdep' or norm(p[1]) not in modules:continue
        n=norm(p[1]);group=None;pre=[];post=[]
        for tok in p[2:]:
            if tok=='pre:':group=pre
            elif tok=='post:':group=post
            elif group is not None:group.append(norm(tok))
        for d in pre+post:
            if d not in modules and d not in builtin:raise ValueError('Missing softdep '+d)
        for d in pre:
            if d in modules and d!=n:
                if reaches(d,n):raise ValueError('Softdep pre-order cycle')
                deps[n].add(d)
        for d in post:
            if d in modules and d!=n:
                if reaches(n,d):raise ValueError('Softdep post-order cycle')
                deps[d].add(n)
        soft.append(line)
constraints=[];deferred=[]
for edge in dt['edges']:
    a=resolved_node(edge['consumer']);z=resolved_node(edge['supplier'])
    if a not in modules or z not in modules or a==z:continue
    review={'consumer_module':a,'supplier_module':z,'property':edge['property'],
            'consumer':edge['consumer'],'supplier':edge['supplier']}
    if reaches(z,a):
        review['reason']='would conflict with hard/soft dependency or accepted supplier order'
        deferred.append(review);continue
    deps[a].add(z);constraints.append(review)
order=[];remaining=set(modules)
while remaining:
    ready=[n for n in modules if n in remaining and deps[n]<=set(order)]
    if not ready:raise ValueError('Module ordering cycle')
    order.append(ready[0]);remaining.remove(ready[0])
save('probe-order-review.json',{'module_order':order,'accepted_supplier_constraints':constraints,
    'deferred_probe_constraints':deferred,'runtime_verified':False})
# Re-run depmod on the 26-module subset in a separate standard module layout.
candidate=stage/out.name;candidate.mkdir()
root=candidate/'depmod-validation.NOT-FLASHABLE';ver=root/'lib/modules'/release
ver.mkdir(parents=True)
(out/'candidate-path.txt').write_text(str(candidate)+'\n')
for n in order:
    rec=modules[n];name=rec['file']
    if pathlib.Path(name).name!=name or not name.endswith('.ko'):raise ValueError('Unsafe module filename')
    src=old/name;rel=pathlib.PurePosixPath(full_paths[n])
    if rel.is_absolute() or '..' in rel.parts:raise ValueError('Unsafe depmod path')
    dst=ver/rel;copy(src,dst)
    if digest(dst)!=rec['sha256']:raise ValueError('FB105 module bytes changed: '+n)
for name in ('modules.builtin','modules.builtin.modinfo'):
    if (tree/name).is_file():copy(tree/name,ver/name)
(ver/'modules.order').write_text('\n'.join(full_paths[n] for n in order)+'\n')
checks=[]
for name,opts in [('generate',[]),('versions',['-e','-E',str(b/'Module.symvers')]),('symbols',['-e','-F',str(b/'System.map')])]:
    if name=='symbols' and not (b/'System.map').is_file():
        checks.append({'name':name,'status':'SKIPPED','reason':'System.map missing'});continue
    rc,s,e=run(['depmod','-a','-b',str(root),*opts,release])
    (out/f'depmod-{name}.log').write_text(s+e)
    warnings=[x for x in (s+'\n'+e).splitlines() if re.search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',x,re.I)]
    checks.append({'name':name,'returncode':rc,'diagnostics':warnings,'status':'PASS' if not rc and not warnings else 'FAIL'})
save('depmod-checks.json',checks)
if any(c['status']=='FAIL' for c in checks):raise RuntimeError('Subset depmod failed')
subset={}
for line in (ver/'modules.dep').read_text().splitlines():
    l,sep,r=line.partition(':')
    if sep:subset[norm(l)]=[norm(x) for x in r.split()]
if set(subset)!=set(modules):raise ValueError('Subset depmod inventory mismatch')
for n in modules:
    if any(d not in modules for d in subset[n]):raise ValueError('Subset unresolved dependency')
# Android flat-text module-only candidate. Do not copy binary depmod indices
# whose embedded paths refer to the standard validation tree.
payload=candidate/'module-only-ramdisk.NOT-FLASHABLE';flat=payload/'lib/modules';flat.mkdir(parents=True)
names={n:modules[n]['file'] for n in order}
if len(set(names.values()))!=len(order):raise ValueError('Duplicate filenames')
for n in order:copy(ver/full_paths[n],flat/names[n])
(flat/'modules.load').write_text('\n'.join(names[n] for n in order)+'\n')
(flat/'modules.dep').write_text('\n'.join(names[n]+': '+' '.join(names[d] for d in subset[n]) for n in order)+'\n')
for name in ('modules.alias','modules.symbols'):
    if (ver/name).is_file():copy(ver/name,flat/name)
(flat/'modules.softdep').write_text('\n'.join(soft)+'\n' if soft else '')
# No modules.options, blocklist or other init settings are invented or overridden.
manifest=[{'file':str(p.relative_to(payload)),'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(flat.iterdir()) if p.is_file()]
save('ramdisk-payload-manifest.json',manifest)
# Check literal flat-file references and relative ordering from generated metadata.
positions={names[n]:i for i,n in enumerate(order)}
for line in (flat/'modules.dep').read_text().splitlines():
    l,_,r=line.partition(':')
    if not (flat/l).is_file():raise ValueError('Missing depmod module')
    for d in r.split():
        if not (flat/d).is_file() or positions[d]>=positions[l]:raise ValueError('Missing or unordered hard dependency')
# Standalone deterministic newc CPIO: module-only, deliberately no init or boot header.
archive=candidate/'first-stage-modules.NOT-FLASHABLE.cpio'
def padding(f):f.write(b'\0'*((-f.tell())%4))
def entry(f,name,mode,data,ino,nlink=1):
    raw=name.encode()+b'\0'
    fields=[ino,mode,0,0,nlink,0,len(data),0,0,0,0,len(raw),0]
    f.write(b'070701'+b''.join(f'{v:08x}'.encode() for v in fields))
    f.write(raw);padding(f);f.write(data);padding(f)
with archive.open('wb') as f:
    ino=1
    for name in ('lib','lib/modules'):
        entry(f,name,stat.S_IFDIR|0o755,b'',ino,2);ino+=1
    for p in sorted(flat.iterdir()):
        if not p.is_file():raise ValueError('Unexpected payload content')
        entry(f,str(p.relative_to(payload)),stat.S_IFREG|0o644,p.read_bytes(),ino);ino+=1
    entry(f,'TRAILER!!!',0,b'',ino)
# Independently parse CPIO and hash each payload file.
unpacked={};trailer=False
with archive.open('rb') as f:
    while True:
        hdr=f.read(110)
        if len(hdr)!=110 or hdr[:6]!=b'070701':raise ValueError('Invalid newc header')
        values=[int(hdr[6+i*8:14+i*8],16) for i in range(13)]
        mode=values[1];size=values[6];namesize=values[11]
        raw=f.read(namesize)
        if not raw.endswith(b'\0'):raise ValueError('Invalid cpio name')
        name=raw[:-1].decode();f.seek((-f.tell())%4,1)
        data=f.read(size)
        if len(data)!=size:raise ValueError('Truncated CPIO')
        f.seek((-f.tell())%4,1)
        if name=='TRAILER!!!':trailer=True;break
        pp=pathlib.PurePosixPath(name)
        if pp.is_absolute() or '..' in pp.parts:raise ValueError('Unsafe CPIO entry')
        if stat.S_ISREG(mode):
            if name in unpacked:raise ValueError('Duplicate CPIO entry')
            unpacked[name]=hashlib.sha256(data).hexdigest()
        elif not stat.S_ISDIR(mode):raise ValueError('Unexpected CPIO file type')
if not trailer or unpacked!={r['file']:r['sha256'] for r in manifest}:raise ValueError('CPIO roundtrip mismatch')
# Inspect an expressly provided original ramdisk directory, without modifying it.
original=os.environ.get('TAOYAO_RAMDISK_ROOT')
ramdisk_review={'source_provided':bool(original),'source_root':original,'stock_files_modified':False,
                'init_integration_verified':False,'original_module_lists':[],'fstab_review':[],'init_files':[]}
if original:
    original=pathlib.Path(original)
    if not original.is_dir():raise FileNotFoundError(original)
    # Limit to actual init/first-stage paths; no full ROM extraction or firmware rewriting.
    for rel in ('init','init.rc','first_stage_ramdisk/init','first_stage_ramdisk/init.rc'):
        p=original/rel
        if p.is_file() and not p.is_symlink():ramdisk_review['init_files'].append({'path':rel,'sha256':digest(p)})
    for folder in (original,original/'first_stage_ramdisk',original/'etc',original/'first_stage_ramdisk/etc'):
        if not folder.is_dir():continue
        for p in sorted(folder.glob('fstab*')):
            if not p.is_file() or p.is_symlink() or p.stat().st_size>1024*1024:continue
            txt=p.read_text(errors='replace')
            ramdisk_review['fstab_review'].append({'path':str(p.relative_to(original)),'sha256':digest(p),
                'first_stage_mount_present':'first_stage_mount' in txt,'avb_present':bool(re.search(r'\bavb(?:=|\b)',txt)),
                'encryption_flags_present':bool(re.search(r'fileencryption|metadata_encryption',txt))})
    for folder in (original/'lib/modules',original/'first_stage_ramdisk/lib/modules'):
        if not folder.is_dir():continue
        for p in sorted(folder.glob('modules.load*'))+sorted(folder.glob('*/modules.load*')):
            if not p.is_file() or p.is_symlink() or p.stat().st_size>1024*1024:continue
            vals=[norm(l.split('#',1)[0].strip()) for l in p.read_text(errors='replace').splitlines() if l.split('#',1)[0].strip()]
            ramdisk_review['original_module_lists'].append({'path':str(p.relative_to(original)),
                'entries':len(vals),'missing_from_candidate':[n for n in vals if n not in modules and n not in builtin]})
save('android-init-review.json',ramdisk_review)
summary={'kernel_release':release,'candidate':str(candidate),'module_count':len(order),'payload_files':len(manifest),
         'depmod_checks':checks,'supplier_constraints_accepted':len(constraints),'deferred_probe_constraints':len(deferred),
         'cpio':str(archive),'cpio_bytes':archive.stat().st_size,'cpio_sha256':digest(archive),'cpio_roundtrip':'PASS',
         'complete_ramdisk':False,'original_ramdisk_provided':bool(original),'android_init_integrated':False,
         'runtime_verified':False,'build_performed':False,'source_changes':0,'device_writes':0,'flash_ready':False,
         'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('MODULE-ONLY CPIO PASS; ORIGINAL RAMDISK/INIT REQUIRED; NOT FLASHABLE\n')
print(f"FB106: modules={len(order)}; CPIO roundtrip PASS; deferred probe constraints={len(deferred)}; complete ramdisk=NO")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
