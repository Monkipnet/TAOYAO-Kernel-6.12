#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch125-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,subprocess,shutil,re,os
base,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={123:'Fz2adu6n',124:'p61cPlPk'}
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
last,old=j(124),j(123)
if last['kernel_release']!=old['kernel_release'] or not last['provider_abi_hash_match']:raise ValueError('previous stage invalid')
review=j(124,'compiled-interconnect-review.json');graph=j(123,'interconnect-partial-graph.json');module=pathlib.Path(review['module_path'])
if not module.is_file() or digest(module)!=review['sha256']:raise ValueError('compiled provider changed')
# readelf provides section and relocation metadata, not decoded node fields.
exe=shutil.which('llvm-readelf') or shutil.which('readelf');results={}
for label,flags in [('symbols',['-Ws']),('relocations',['-Wr']),('sections',['-WS'])]:
 if not exe:results[label]={'status':'UNAVAILABLE'};continue
 p=subprocess.run([exe,*flags,str(module)],capture_output=True,text=True)
 if len(p.stdout)>32*1024*1024:raise ValueError('readelf output too large')
 (out/('readelf-'+label+'.txt')).write_text(p.stdout)
 results[label]={'status':'OK' if p.returncode==0 else 'FAILED','returncode':p.returncode,'stderr':p.stderr[-1000:]}
source_nodes={x['id']:x for x in graph['nodes']};ids=sorted({x for r in graph['routes'] for x in r.get('path',[])})
route_nodes=[{'id':i,'source_symbol':source_nodes.get(i,{}).get('name'),'source_links':source_nodes.get(i,{}).get('links',[])} for i in ids]
save('edge-evidence.json',{'module_path':str(module),'module_sha256':review['sha256'],'readelf':results,'source_route_nodes':route_nodes,
 'compiled_struct_layout_verified':False,'compiled_edge_values_verified':False,
 'note':'ELF metadata and source edges collected separately. Numeric struct field offsets and relocations are not decoded as proven edges.'})
explicit=os.environ.get('TAOYAO_INIT_SOURCE'); roots=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO/ROM_WORKSPACE/system/core/init'),pathlib.Path('/root/TAOYAO/system/core/init'),pathlib.Path('/root/android/system/core/init')]
found=[]
for root in roots:
 if root.is_dir() and not root.is_symlink():
  files=[]
  for name in ('init.cpp','first_stage_init.cpp','first_stage_mount.cpp'):
   p=root/name
   if p.is_file() and not p.is_symlink():files.append({'file':name,'sha256':digest(p)})
  if files:found.append({'directory':str(root),'files':files})
save('init-source-discovery.json',{'checked_paths':[str(x) for x in roots],'candidates':found,'network_download_attempted':False,'identity_verified':False})
summary={'kernel_release':last['kernel_release'],'provider_sha256_match':True,'readelf':results,'source_route_nodes':len(ids),'compiled_edge_values_verified':False,
 'init_source_candidates':len(found),'init_source_matches_stock_verified':False,'first_stage_path_verified':False,'interconnect_runtime_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('ELF EDGE EVIDENCE COLLECTED; EDGE VALUES AND INIT UNVERIFIED; NOT FLASHABLE\n')
print(f"FB125: source route nodes={len(ids)}; compiled edges=UNVERIFIED; init candidates={len(found)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
