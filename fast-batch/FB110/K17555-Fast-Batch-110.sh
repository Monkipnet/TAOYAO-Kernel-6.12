#!/usr/bin/env bash
# Read-only audit of existing build artifacts. No modules are loaded or modified.
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch110-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$B" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 8 "$OUT/run.log"; exit 1; }
import pathlib,sys,tarfile,json,hashlib,time,collections
base,b,out=map(pathlib.Path,sys.argv[1:])
start=time.monotonic()
batches={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',105:'37KTxRKl',
         107:'ctJN6PH6',108:'qm6rfBxM',109:'72oCaVn3'}
def raw(batch,name):
    stem=f'K17555-fast-batch{batch}-reports-{batches[batch]}'
    p=base/stem/name
    if p.is_file():
        if p.stat().st_size>24*1024*1024: raise ValueError('oversized report')
        return p.read_bytes()
    with tarfile.open(base/(stem+'.tar.gz'),'r:gz') as t:
        m=t.getmember(stem+'/'+name)
        if not m.isfile() or m.size>24*1024*1024: raise ValueError('invalid report member')
        return t.extractfile(m).read()
def j(batch,name='summary.json'): return json.loads(raw(batch,name))
def save(name,doc): (out/name).write_text(json.dumps(doc,indent=2)+'\n')
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').replace('-','_')
def relpath(s):
    p=pathlib.PurePosixPath(s)
    if p.is_absolute() or '..' in p.parts: raise ValueError('invalid relative path')
    return p
full,prior,review,build,stock,dt=(j(i) for i in (103,108,109,101,107,105))
release=prior['kernel_release']
if any(x['kernel_release']!=release for x in (full,review,dt)): raise ValueError('release mismatch')
if not review['depmod_pass'] or not review['storage_crypto_static_pass'] or not full['depmod_pass']:
    raise ValueError('previous static validation failed')
if not all(x['status']=='PASS' for x in review['depmod_checks']):
    raise ValueError('FB109 dependency verification incomplete')
if review['first_stage_candidate']!=prior['candidate']: raise ValueError('candidate changed')
if (b/'.config').read_bytes()!=raw(100,'config.after') or sha(b/'arch/arm64/boot/Image')!=build['image_sha256'] or sha(b/'Module.symvers')!=build['module_symvers_sha256']:
    raise ValueError('build artifacts changed since FB101')
root=pathlib.Path(prior['candidate'])
flat=root/'primary-first-stage.NOT-FLASHABLE/lib/modules'
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
if not flat.is_dir() or not tree.is_dir(): raise FileNotFoundError('FB103/108 staging missing')
records=j(108,'native-first-stage-inventory.json')
modules={r['module']:r for r in records}
if len(modules)!=len(records) or len(modules)!=prior['first_stage_candidate_modules']:
    raise ValueError('inventory count mismatch')
graph={}; paths={}
for line in (tree/'modules.dep').read_text().splitlines():
    l,sep,r=line.partition(':')
    if not sep: continue
    n=norm(l); path=relpath(l)
    if n in graph: raise ValueError('duplicate provider '+n)
    paths[n]=path; graph[n]=[norm(x) for x in r.split()]
if len(graph)!=full['module_total']: raise ValueError('full module tree count mismatch')
builtin={norm(x) for x in (tree/'modules.builtin').read_text().splitlines() if x.strip()}
expected_files=[r['file'] for r in records]
if len(set(expected_files))!=len(records): raise ValueError('duplicate module filenames')
manifest=root/'modules.load.PRIMARY.REVIEW.txt'
loaded=[l.split('#',1)[0].strip() for l in manifest.read_text().splitlines() if l.split('#',1)[0].strip()]
order=[norm(x) for x in loaded]; positions={n:i for i,n in enumerate(order)}
manifest_ok=loaded==expected_files and len(positions)==len(records)
unexpected=sorted(set(p.name for p in flat.glob('*.ko'))-set(expected_files))
integrity=[]
for n,r in modules.items():
    name=relpath(r['file'])
    if len(name.parts)!=1: raise ValueError('invalid candidate filename')
    p=flat/name; q=tree/paths[n] if n in paths else None
    integrity.append({'module':n,'candidate_hash_ok':p.is_file() and not p.is_symlink() and sha(p)==r['sha256'],
                      'full_tree_hash_ok':bool(q and q.is_file() and sha(q)==r['sha256'])})
integrity_ok=not unexpected and all(x['candidate_hash_ok'] and x['full_tree_hash_ok'] for x in integrity)
save('candidate-integrity.json',{'modules':integrity,'unexpected_files':unexpected,'manifest_exact':manifest_ok})
missing=[]; out_of_order=[]; soft_review=[]
for n in modules:
    for d in graph.get(n,[]):
        if d in builtin: continue
        if d not in modules: missing.append({'module':n,'dependency':d})
        elif n not in positions or d not in positions or positions[d]>=positions[n]:
            out_of_order.append({'module':n,'dependency':d})
softfile=tree/'modules.softdep'
if softfile.is_file():
    for line in softfile.read_text().splitlines():
        p=line.split()
        if len(p)<2 or p[0]!='softdep' or norm(p[1]) not in modules: continue
        n=norm(p[1]); group=None
        for tok in p[2:]:
            if tok in ('pre:','post:'): group=tok; continue
            if group is None: continue
            d=norm(tok)
            if d in builtin: continue
            if d not in positions or n not in positions: state='NOT_IN_MANIFEST'
            else:
                correct=positions[d]<positions[n] if group=='pre:' else positions[d]>positions[n]
                state='ORDER_OK' if correct else 'ORDER_REVIEW'
            soft_review.append({'module':n,'dependency':d,'type':group[:-1],'status':state})
save('dependency-review.json',{'missing_hard_dependencies':missing,'hard_order_issues':out_of_order,'soft_dependencies':soft_review,'softdep_file_present':softfile.is_file()})
hard_ok=not missing and not out_of_order
soft_ok=all(x['status']=='ORDER_OK' for x in soft_review)
# A missing hard dependency edge is not evidence that a legacy feature is unnecessary.
pending=review['remaining_runtime_or_feature_review']
legacy={x['stock']:x for x in j(109,'legacy-closure-review.json')}
migration=j(108,'stock-to-native-migration.json')
stock_names=[x['stock'] for x in migration]
if len(stock_names)!=prior['stock_primary_entries'] or len(set(stock_names))!=len(stock_names):
    raise ValueError('stock migration coverage mismatch')
if set(pending)!=set(prior['pending_review'])-set(review['abi_linkage_confirmed']):
    raise ValueError('legacy review mismatch')
legacy_rows=[]
for n in pending:
    dependents=sorted(m for m in modules if n in graph.get(m,[]))
    all_dependents=sorted(m for m in graph if n in graph[m])
    legacy_rows.append({'stock':n,'FB109_status':legacy[n]['status'],'same_name_compiled':n in graph,
                        'same_name_builtin':n in builtin,'direct_candidate_dependents':dependents,
                        'direct_full_tree_dependents':all_dependents,'runtime_or_feature_status':'UNVERIFIED'})
save('legacy-dependency-review.json',legacy_rows)
# Prior stock metadata only, not an actual Android init execution or mount test.
frags=j(107,'stock-fragment-inventory.json')
fstab=sum(len(x.get('fstab',[])) for x in frags)
init=sum(len(x.get('init_files',[])) for x in frags)
readiness={'stock_ramdisk_reference_recovered':stock['stock_ramdisk_recovered'],
           'stock_fstab_reference_count':fstab,'stock_vendor_ramdisk_init_files':init,
           'native_dt_unresolved':len(dt['dt_unresolved_nodes']),
           'native_dt_ambiguous':len(dt['dt_ambiguous_nodes']),
           'module_manifest_exact':manifest_ok,'module_hashes_match':integrity_ok,
           'hard_dependency_order_complete':hard_ok,'soft_dependency_order_review_clear':soft_ok,
           'legacy_runtime_or_feature_review_remaining':len(pending),
           'android_init_integrated':False,'root_mount_verified':False,
           'fbe_runtime_verified':False,'runtime_verified':False,'flash_ready':False}
save('first-stage-readiness.json',readiness)
static=manifest_ok and integrity_ok and hard_ok and soft_ok
summary={'kernel_release':release,'candidate_modules':len(records),
         'stock_primary_migration_entries':len(migration),'legacy_review_remaining':len(pending),
         'legacy_with_hard_candidate_edge':sum(bool(x['direct_candidate_dependents']) for x in legacy_rows),
         'manifest_pass':manifest_ok,'hash_pass':integrity_ok,'hard_dependency_pass':hard_ok,
         'soft_dependency_pass':soft_ok,'static_pass':static,'readiness':readiness,
         'source_changes':0,'build_performed':False,'device_writes':0,'flash_ready':False,
         'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('STATIC AUDIT PASS' if static else 'STATIC AUDIT REVIEW')+'; RUNTIME REVIEW PENDING; NOT FLASHABLE\n')
print(f"FB110: modules={len(records)}; manifest={manifest_ok}; hashes={integrity_ok}; hard={hard_ok}; soft={soft_ok}; legacy pending={len(pending)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
