#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch120-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,fnmatch,re,subprocess,time
base,build,kernel,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',115:'tkkEVLoy',118:'km05NAWK',119:'lQBrIf1u'}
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
def norm(p):return pathlib.PurePosixPath(p).name.removesuffix('.ko').replace('-','_')
last=j(119);fb118=j(118);fb115=j(115);full=j(103);built=j(101);release=full['kernel_release']
if any(x['kernel_release']!=release for x in (last,fb118,fb115)):raise ValueError('release mismatch')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=built['image_sha256'] or digest(build/'Module.symvers')!=built['module_symvers_sha256']:raise ValueError('kernel build changed')
candidate=pathlib.Path(fb115['candidate_path'])
if not candidate.is_file() or digest(candidate)!=fb115['candidate_sha256']:raise ValueError('FB115 candidate changed')
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
abi={x['module']:x for x in j(101,'native-module-abi.json')}
providers=j(119,'provider-resolution.json')['providers'];resources=j(118,'display-resource-bindings.json')['dt']; aliases=[]
for line in (tree/'modules.alias').read_text().splitlines():
 p=line.split()
 if len(p)==3 and p[0]=='alias' and p[1].startswith('of:') and re.search(r'C[^*?]+',p[1]):aliases.append((p[1],norm(p[2])))
first={x['module'] for x in j(115,'module-order.json')};rows=[]
for comp,record in sorted(providers.items()):
 possible=sorted({n for pattern,n in aliases if fnmatch.fnmatchcase('of:N*T*C'+comp,pattern)})
 modules=[]
 for n in possible:
  rec=abi.get(n);p=tree/rec['path'] if rec else None
  valid=bool(rec and p.is_file() and digest(p)==rec['sha256'] and not rec['problems'] and not rec['crc_mismatches'])
  modules.append({'module':n,'abi_and_hash_match':valid,'in_FB115_first_stage':n in first})
 rows.append({'compatible':comp,'observed_in':record['observed_in'],'source_matches':record['source_matches'],
              'compiled_module_aliases':modules,'builtin_driver_match_checked':False,'runtime_bound':False})
save('compiled-providers.json',rows)
# Resolve numeric IDs only against headers directly included by the corresponding
# compatible provider source; duplicate or expression values remain ambiguous.
routes=[]
for side in ('stock','native'):
 icc=resources[side]['interconnects']
 for group in icc.get('named_groups',[]):
  ends=[]
  for endpoint in group['endpoints']:
   provider=endpoint.get('supplier');args=endpoint.get('args',[]);comps=icc.get('provider_compatibles',{}).get(provider,[])
   matched=[]
   for comp in comps:
    info=providers.get(comp,{})
    for hdr,content in info.get('direct_included_binding_headers',{}).items():
     header=kernel/'include'/hdr
     header_ok=header.is_file() and not header.is_symlink() and digest(header)==content['sha256']
     if not header_ok:raise ValueError('binding header changed '+hdr)
     for line in content['definitions']:
      m=re.match(r'^#\s*define\s+(\w+)\s+\(?\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*\)?\s*$',line['text'])
      if m and len(args)==1 and int(m.group(2),16 if m.group(2).lower().startswith('0x') else 10)==args[0]:matched.append({'compatible':comp,'header':hdr,'symbol':m.group(1)})
   ends.append({'supplier':provider,'args':args,'provider_compatibles':comps,'binding_id_candidates':matched})
  routes.append({'side':side,'name':group['name'],'endpoints':ends,'graph_route_verified':False})
save('interconnect-routes.json',{'routes':routes,'note':'Named numeric IDs alone do not prove provider membership or a reachable fabric path.'})
summary={'kernel_release':release,'candidate_sha256_match':True,'providers':len(rows),'providers_with_verified_module':sum(any(m['abi_and_hash_match'] for m in r['compiled_module_aliases']) for r in rows),
 'native_paths_examined':sum(x['side']=='native' for x in routes),'stock_paths_examined':sum(x['side']=='stock' for x in routes),
 'source_matches_built_objects_verified':False,'builtin_matches_fully_checked':False,'interconnect_route_verified':False,'first_stage_path_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'build_performed':False,'source_changes':0,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('STATIC PROVIDER REVIEW; FABRIC ROUTE AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB120: providers={len(rows)}; verified module aliases={summary['providers_with_verified_module']}; interconnect route=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
