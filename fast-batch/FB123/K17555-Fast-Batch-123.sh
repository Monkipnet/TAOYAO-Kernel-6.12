#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch123-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,collections,os
base,k,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={120:'c1boaVZp',121:'f6dBa1RD',122:'J7bCJT0H'}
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
last,old,prior=j(121),j(120),j(122)
if len({x['kernel_release'] for x in (last,old,prior)})!=1 or not last['depmod_pass']:raise ValueError('previous stage invalid')
candidate=pathlib.Path(last['candidate_path'])
if not candidate.is_file() or digest(candidate)!=last['candidate_sha256']:raise ValueError('FB121 candidate changed')
evidence=j(122,'interconnect-source-evidence.json'); graph={}; errors=[]; sources=[]
for src in evidence['provider_files']:
 rel=pathlib.PurePosixPath(src['path'])
 if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe source path')
 p=k/rel
 if not p.is_file() or digest(p)!=src['sha256']:raise ValueError('provider source changed '+str(rel))
 text=p.read_text(errors='replace'); sources.append(str(rel))
 # Only a single literal initializer with literal .id and .links is accepted.
 for m in re.finditer(r'\bstatic\s+struct\s+qcom_icc_node\s+(\w+)\s*=\s*\{(.*?)\n\s*\};',text,re.S):
  name,body=m.group(1),m.group(2);ids=re.findall(r'\.id\s*=\s*([A-Za-z_]\w*)\s*,',body)
  links=re.search(r'\.links\s*=\s*\{([^{}]*)\}',body,re.S);num=re.search(r'\.num_links\s*=\s*(\d+)',body)
  if len(ids)!=1:errors.append({'node':name,'reason':'id not a unique identifier'});continue
  clean=re.sub(r'/\*.*?\*/|//[^\n]*','',links.group(1),flags=re.S) if links else ''
  parts=[x.strip() for x in clean.split(',') if x.strip()]
  if any(not re.fullmatch(r'[A-Za-z_]\w*',x) for x in parts) or (num and int(num.group(1))!=len(parts)) or (links and not num):
   errors.append({'node':name,'id':ids[0],'reason':'unparsed link or count'});continue
  node={'name':name,'id':ids[0],'links':parts,'source':str(rel),'line':text.count('\n',0,m.start())+1}
  graph.setdefault(ids[0],[]).append(node)
unique={n:x[0] for n,x in graph.items() if len(x)==1};ambiguous={n for n,x in graph.items() if len(x)>1}
def walk(a,b):
 if a not in unique or b not in unique:return {'result':'UNRESOLVED_ENDPOINT'}
 q=collections.deque([(a,[a])]);seen={a};unknown=set()
 while q:
  n,path=q.popleft()
  if n==b:return {'result':'PATH_FOUND_IN_PARSED_SOURCE','path':path,'unknown_edges_seen':sorted(unknown)}
  for d in unique[n]['links']:
   if d not in unique:unknown.add(d);continue
   if d not in seen:seen.add(d);q.append((d,path+[d]))
 return {'result':'PATH_NOT_FOUND_IN_PARTIAL_GRAPH','unknown_edges_seen':sorted(unknown)}
route_results=[]
for route in j(120,'interconnect-routes.json')['routes']:
 ends=route['endpoints']; names=[]
 for ep in ends:
  vals=sorted(set(x['symbol'] for x in ep['binding_id_candidates']))
  names.append(vals[0] if len(vals)==1 else None)
 result=walk(*names) if len(names)==2 and all(names) else {'result':'AMBIGUOUS_BINDING_ID'}
 route_results.append({'side':route['side'],'name':route['name'],'endpoint_symbols':names,**result})
save('interconnect-partial-graph.json',{'sources':sources,'nodes':list(unique.values()),'ambiguous_ids':sorted(ambiguous),'parse_issues':errors,'routes':route_results,
 'note':'Static partial source graph only. Provider descriptor membership, compiled code, live probe and QoS are not established.'})
# Recover source location only from explicit input or narrow documented workspace candidates.
explicit=os.environ.get('TAOYAO_INIT_SOURCE'); options=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO/ROM_WORKSPACE/system/core/init'),pathlib.Path('/root/TAOYAO/system/core/init'),pathlib.Path('/root/android/system/core/init')]
found=[]
for p in options:
 if p.is_dir() and not p.is_symlink():
  sample=[q.name for q in (p/'init.cpp',p/'first_stage_init.cpp',p/'first_stage_mount.cpp') if q.is_file() and not q.is_symlink()]
  if sample:found.append({'directory':str(p),'matching_files':sample})
save('init-source-discovery.json',{'checked_paths':[str(p) for p in options],'candidates':found,'stock_binary_identity_verified':False,'first_stage_path_verified':False,
 'note':'Existing source candidates are not proven to match the stock executable. No network download was performed.'})
summary={'kernel_release':last['kernel_release'],'candidate_sha256_match':True,'graph_nodes_unique':len(unique),'graph_ambiguous_ids':len(ambiguous),'graph_parse_issues':len(errors),
 'routes':route_results,'init_source_candidates':len(found),'source_matches_built_objects_verified':False,'interconnect_runtime_verified':False,
 'init_source_matches_stock_verified':False,'first_stage_path_verified':False,'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('PARTIAL SOURCE GRAPH; INIT PATH AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB123: graph nodes={len(unique)}; parse issues={len(errors)}; source candidates={len(found)}; runtime=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
