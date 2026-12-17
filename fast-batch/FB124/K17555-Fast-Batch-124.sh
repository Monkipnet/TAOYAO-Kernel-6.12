#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch124-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,subprocess,shutil,os
base,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',121:'f6dBa1RD',123:'Fz2adu6n'}
def get(b,n):
 s=f'K17555-fast-batch{b}-reports-{stems[b]}';p=base/s/n
 if p.is_file():
  if p.stat().st_size>24*1024*1024:raise ValueError('oversized report')
  return p.read_bytes()
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as t:
  m=t.getmember(s+'/'+n)
  if not m.isfile() or m.size>24*1024*1024:raise ValueError('invalid report member')
  return t.extractfile(m).read()
def j(b,n='summary.json'):return json.loads(get(b,n))
def save(n,x):(out/n).write_text(json.dumps(x,indent=2)+'\n')
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for x in iter(lambda:f.read(1024*1024),b''):h.update(x)
 return h.hexdigest()
last,full,baseline,prev=(j(121),j(103),j(101),j(123));release=last['kernel_release']
if any(x['kernel_release']!=release for x in (full,prev)):raise ValueError('release mismatch')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=baseline['image_sha256'] or digest(build/'Module.symvers')!=baseline['module_symvers_sha256']:raise ValueError('build changed')
candidate=pathlib.Path(last['candidate_path'])
if not candidate.is_file() or digest(candidate)!=last['candidate_sha256']:raise ValueError('candidate changed')
abi={x['module']:x for x in j(101,'native-module-abi.json')};rec=abi['qnoc_yupik'];rel=pathlib.PurePosixPath(rec['path'])
if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe module path')
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release;p=tree/rel
if not p.is_file() or digest(p)!=rec['sha256'] or rec['problems'] or rec['crc_mismatches']:raise ValueError('provider module ABI/hash mismatch')
order={x['module'] for x in j(121,'module-order.json')};graph=j(123,'interconnect-partial-graph.json')
nodes=graph['nodes']; names={x['id']:x['name'] for x in nodes}; targets=sorted({n for route in graph['routes'] for n in route.get('path',[])})
# nm is metadata inspection only; absent symbols can result from stripping or LTO.
exe=shutil.which('llvm-nm') or shutil.which('nm');symbols=set();nm_status='UNAVAILABLE';nm_error=''
if exe:
 r=subprocess.run([exe,'-a',str(p)],capture_output=True,text=True);nm_status='OK' if r.returncode==0 else 'FAILED';nm_error=r.stderr[-2000:]
 if r.returncode==0:
  for line in r.stdout.splitlines():
   cols=line.split()
   if len(cols)>=2:symbols.add(cols[-1])
review=[]
for ident in targets:
 name=names.get(ident);review.append({'id':ident,'source_node_symbol':name,'symbol_found_in_module':bool(name and name in symbols) if nm_status=='OK' else None})
save('compiled-interconnect-review.json',{'module_path':str(p),'sha256':rec['sha256'],'vermagic':rec['vermagic'],'crc_checks':rec['crc_checks'],
 'module_in_FB121': 'qnoc_yupik' in order,'nm_status':nm_status,'nm_error':nm_error,'route_node_symbols':review,
 'note':'Symbol presence is static evidence only; missing symbols may be stripped or optimized. It does not prove graph edges or runtime routing.'})
explicit=os.environ.get('TAOYAO_INIT_SOURCE'); candidates=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO/ROM_WORKSPACE/system/core/init'),pathlib.Path('/root/TAOYAO/system/core/init'),pathlib.Path('/root/android/system/core/init')]
found=[]
for root in candidates:
 if root.is_dir() and not root.is_symlink():
  files=[]
  for name in ('init.cpp','first_stage_init.cpp','first_stage_mount.cpp'):
   f=root/name
   if f.is_file() and not f.is_symlink():files.append({'file':name,'sha256':digest(f)})
  if files:found.append({'directory':str(root),'files':files})
save('init-source-discovery.json',{'checked_paths':[str(x) for x in candidates],'candidates':found,'source_matches_stock_init_verified':False,
 'note':'Search is limited to known locations or TAOYAO_INIT_SOURCE. No download is performed.'})
summary={'kernel_release':release,'candidate_sha256_match':True,'provider_abi_hash_match':True,'provider_in_first_stage':'qnoc_yupik' in order,
 'nm_status':nm_status,'route_nodes_checked':len(review),'route_nodes_with_symbol':sum(x['symbol_found_in_module'] is True for x in review),
 'init_source_candidates':len(found),'source_matches_build_verified':False,'route_edges_verified':False,'interconnect_runtime_verified':False,
 'init_source_matches_stock_verified':False,'first_stage_path_verified':False,'display_hardware_verified':False,'fbe_runtime_verified':False,
 'flash_ready':False,'build_performed':False,'source_changes':0,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('STATIC MODULE EVIDENCE; ROUTE AND INIT UNVERIFIED; NOT FLASHABLE\n')
print(f"FB124: provider ABI=PASS; route symbols={summary['route_nodes_with_symbol']}/{len(review)}; init source={len(found)}; runtime=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
