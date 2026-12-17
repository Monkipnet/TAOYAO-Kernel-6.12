#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch122-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,os
base,k,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={114:'XyK52gow',119:'lQBrIf1u',120:'c1boaVZp',121:'f6dBa1RD'}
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
last=j(121);review=j(120);p=pathlib.Path(last['candidate_path'])
if last['kernel_release']!=review['kernel_release'] or not last['depmod_pass']:raise ValueError('previous stage incomplete')
if not p.is_file() or digest(p)!=last['candidate_sha256']:raise ValueError('FB121 candidate changed')
if not k.is_dir():raise FileNotFoundError('kernel source missing')
providers=j(119,'provider-resolution.json')['providers'];routes=j(120,'interconnect-routes.json')['routes']
# Restrict inspection to exact source files identified for the route providers.
files=set(); symbols=set()
for route in routes:
 for ep in route['endpoints']:
  for c in ep['binding_id_candidates']:
   symbols.add(c['symbol'])
   for match in providers.get(c['compatible'],{}).get('source_matches',[]):files.add(match['path'])
evidence=[]; missing=[]
for rel in sorted(files):
 path=k/rel
 if not path.is_file() or path.is_symlink():missing.append(rel);continue
 data=path.read_bytes()
 if len(data)>4*1024*1024:raise ValueError('provider source too large')
 lines=data.decode(errors='replace').splitlines();hits=[]
 for i,line in enumerate(lines):
  for sym in sorted(symbols):
   if re.search(r'\b'+re.escape(sym)+r'\b',line):
    hits.append({'line':i+1,'symbol':sym,'context':[{'line':x+1,'text':lines[x].strip()[:300]} for x in range(max(0,i-3),min(len(lines),i+5))]})
 evidence.append({'path':rel,'sha256':hashlib.sha256(data).hexdigest(),'symbol_hits':hits[:1000],'truncated':len(hits)>1000})
save('interconnect-source-evidence.json',{'route_endpoints':routes,'endpoint_symbols':sorted(symbols),'provider_files':evidence,'missing_source_files':missing,
 'note':'Source contexts are evidence, not a parsed complete graph; source-to-build identity and route reachability remain unverified.'})
source=os.environ.get('TAOYAO_INIT_SOURCE');hits=[];n=0;limit=False
if source:
 root=pathlib.Path(source)
 if not root.is_dir():raise FileNotFoundError('TAOYAO_INIT_SOURCE missing')
 for dp,dirs,names in os.walk(root,followlinks=False):
  dirs[:]=sorted(x for x in dirs if not (pathlib.Path(dp)/x).is_symlink())
  for name in sorted(names):
   f=pathlib.Path(dp)/name
   if f.is_symlink() or f.suffix not in ('.cpp','.cc','.c','.h','.hpp') or f.stat().st_size>1048576:continue
   n+=1
   if n>5000:limit=True;break
   for i,line in enumerate(f.read_text(errors='replace').splitlines(),1):
    if re.search(r'modules\.load|/lib/modules|LoadKernelModules|Modprobe|uname\(|utsname',line):
     hits.append({'path':str(f.relative_to(root)),'line':i,'text':line.strip()[:400]})
     if len(hits)>=1000:limit=True;break
   if limit:break
  if limit:break
init=j(114,'init-module-path-review.json')
save('init-path-evidence.json',{'stock_init_sha256':init['init_sha256'],'stock_binary_strings':init['init_strings_related_to_modules'],
 'source_supplied':bool(source),'source_path':source,'files_examined':n,'source_hits':hits,'truncated':limit,
 'source_matches_stock_binary_verified':False,'first_stage_path_verified':False})
summary={'kernel_release':last['kernel_release'],'candidate_sha256_match':True,'interconnect_provider_files':len(evidence),'endpoint_symbols':len(symbols),
 'endpoint_source_hits':sum(len(x['symbol_hits']) for x in evidence),'missing_provider_files':missing,'init_source_supplied':bool(source),
 'interconnect_graph_parsed':False,'interconnect_reachability_verified':False,'source_matches_build_verified':False,'first_stage_path_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('STATIC SOURCE EVIDENCE; ROUTE AND INIT PATH UNVERIFIED; NOT FLASHABLE\n')
print(f"FB122: provider files={len(evidence)}; endpoint symbols={len(symbols)}; route/init=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
