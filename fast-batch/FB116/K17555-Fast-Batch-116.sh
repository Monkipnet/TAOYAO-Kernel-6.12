#!/usr/bin/env bash
# Offline diagnostics of DT compatibility and module-loading evidence.
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch116-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,struct,fnmatch,subprocess,re,time
base,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={90:'xolXS2GN',97:'q6mgyv5u',98:'iHn209ZR',100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',114:'XyK52gow',115:'tkkEVLoy'}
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
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for x in iter(lambda:f.read(1024*1024),b''):h.update(x)
 return h.hexdigest()
def parse(d):
 if len(d)<40:raise ValueError('truncated FDT')
 magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
 if magic!=0xd00dfeed or total>len(d) or off+sz>total or strings+ss>total:raise ValueError('invalid FDT header')
 pos=off;stack=[];nodes={}
 while pos<off+sz:
  if pos+4>off+sz:raise ValueError('truncated FDT token')
  token=struct.unpack_from('>I',d,pos)[0];pos+=4
  if token==1:
   end=d.index(b'\0',pos,off+sz);stack.append(d[pos:end].decode());pos=(end+4)&~3;name='/'.join(stack) or '/'
   if name in nodes:raise ValueError('duplicate FDT node')
   nodes[name]={}
  elif token==2:
   if not stack:raise ValueError('unbalanced FDT')
   stack.pop()
  elif token==3:
   if not stack or pos+8>off+sz:raise ValueError('invalid FDT property')
   n,s=struct.unpack_from('>II',d,pos);pos+=8
   if s>=ss or pos+n>off+sz:raise ValueError('invalid FDT property range')
   end=d.index(b'\0',strings+s,strings+ss);key=d[strings+s:end].decode();nodes['/'.join(stack) or '/'][key]=d[pos:pos+n];pos=(pos+n+3)&~3
  elif token==4:continue
  elif token==9:
   if stack:raise ValueError('unbalanced FDT')
   return nodes
  else:raise ValueError('unknown FDT token')
 raise ValueError('missing FDT end')
def strs(raw):return [x.decode(errors='replace') for x in raw.split(b'\0') if x]
def enabled(nodes,path):
 p=path
 while True:
  v=strs(nodes.get(p,{}).get('status',b'okay\0'))
  if v not in (['ok'],['okay']):return False
  if p=='/':return True
  p=p.rsplit('/',1)[0] or '/'
last=j(115); prev=j(101);full=j(103);review=j(114,'secondary-module-abi-review.json')
release=last['kernel_release']
if full['kernel_release']!=release or not last['depmod_pass'] or not review['native_static_abi_review_pass']:raise ValueError('previous stage incomplete')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=prev['image_sha256'] or digest(build/'Module.symvers')!=prev['module_symvers_sha256']:raise ValueError('kernel build changed')
candidate=pathlib.Path(last['candidate_path'])
if not candidate.is_file() or digest(candidate)!=last['candidate_sha256']:raise ValueError('FB115 candidate changed')
module=pathlib.Path(review['native_path'])
if not module.is_file() or digest(module)!=review['native_sha256']:raise ValueError('native DRM module changed')
p=subprocess.run(['modinfo','-F','alias',str(module)],capture_output=True,text=True)
if p.returncode:raise ValueError('modinfo failed: '+p.stderr.strip())
aliases=sorted(set(x.strip() for x in p.stdout.splitlines() if x.strip().startswith('of:')))
# A generic of:N*T*C* alias is not useful as proof of display binding.
usable=[x for x in aliases if re.search(r'C[^*?]+',x)]
if not usable:raise ValueError('no specific DRM DT aliases')
expected=j(98,'input-sha256.json'); blobs={'native':get(97,'merged.NOT-FLASHABLE.dtb'),'stock':get(90,'stock-merged.dtb')}
if {n:sha(v) for n,v in blobs.items()}!=expected:raise ValueError('DTB hash differs from FB98')
result={}
for label,blob in blobs.items():
 nodes=parse(blob); matches=[]; related=[]
 for path,props in nodes.items():
  comp=strs(props.get('compatible',b'')); matches_here=[]
  for c in comp:
   modalias='of:N*T*C'+c
   matching=[a for a in usable if fnmatch.fnmatchcase(modalias,a)]
   if matching:matches_here.append({'compatible':c,'aliases':matching})
  if matches_here:matches.append({'path':path,'enabled_including_ancestors':enabled(nodes,path),'matches':matches_here,'property_names':sorted(props)})
  if any(re.search(r'(display|dsi|panel|mdss|mdp|sde|gpu)',s,re.I) for s in [path]+comp):
   related.append({'path':path,'enabled_including_ancestors':enabled(nodes,path),'compatible':comp})
 result[label]={'dtb_sha256':sha(blob),'dt_node_count':len(nodes),'direct_alias_matches':matches,'related_display_nodes':related}
save('display-dt-review.json',result)
path_evidence=j(114,'init-module-path-review.json')
save('init-path-review.json',{'init_path':path_evidence['init_path'],'init_sha256':path_evidence['init_sha256'],
 'binary_string_evidence':path_evidence['init_strings_related_to_modules'],
 'FB115_assumed_primary_path':'lib/modules/5.4-gki','FB115_secondary_list_emptied':last['secondary_list_emptied'],
 'first_stage_search_path_verified':False,
 'explanation':'Strings alone do not prove control flow, release-specific directory selection or successful first-stage loading.'})
native_matches=result['native']['direct_alias_matches'];stock_matches=result['stock']['direct_alias_matches']
summary={'kernel_release':release,'candidate_sha256_match':True,'native_drm_sha256_match':True,
 'native_dtb_sha256':result['native']['dtb_sha256'],'stock_dtb_sha256':result['stock']['dtb_sha256'],
 'native_drm_direct_match_count':len(native_matches),'native_drm_enabled_direct_match_count':sum(x['enabled_including_ancestors'] for x in native_matches),
 'stock_drm_direct_match_count':len(stock_matches),'stock_drm_enabled_direct_match_count':sum(x['enabled_including_ancestors'] for x in stock_matches),
 'alias_match_is_runtime_proof':False,'complete_display_dt_supplier_graph_verified':False,'display_firmware_verified':False,
 'first_stage_module_path_verified':False,'android_init_integrated':False,'display_hardware_verified':False,
 'boot_compatibility_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'build_performed':False,'source_changes':0,'stock_images_modified':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC DT ALIAS REVIEW; INIT PATH AND DISPLAY RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB116: DRM enabled DT aliases native={summary['native_drm_enabled_direct_match_count']}, stock={summary['stock_drm_enabled_direct_match_count']}; init path=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
