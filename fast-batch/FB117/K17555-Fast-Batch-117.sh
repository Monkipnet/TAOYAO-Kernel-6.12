#!/usr/bin/env bash
# Offline DT comparison and optional Android init source evidence collection.
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch117-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,struct,re,time,os
base,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={90:'xolXS2GN',97:'q6mgyv5u',98:'iHn209ZR',100:'BjBg7GUq',101:'yqXHhGg6',115:'tkkEVLoy',116:'ZVFojWwr'}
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
def save(n,x):(out/n).write_text(json.dumps(x,indent=2,ensure_ascii=True)+'\n')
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
  if pos+4>off+sz:raise ValueError('truncated token')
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
def status(nodes,path):
 p=path
 while True:
  if strs(nodes.get(p,{}).get('status',b'okay\0')) not in (['ok'],['okay']):return False
  if p=='/':return True
  p=p.rsplit('/',1)[0] or '/'
def cells(raw):
 if len(raw)%4:raise ValueError('not a cell array')
 return list(struct.unpack('>'+str(len(raw)//4)+'I',raw))
def phandle_map(nodes):
 d={}
 for path,props in nodes.items():
  for k in ('phandle','linux,phandle'):
   if k in props:
    x=cells(props[k])
    if len(x)!=1 or (x[0] in d and d[x[0]]!=path):raise ValueError('invalid or duplicate phandle')
    d[x[0]]=path
 return d
refs={'clocks':'#clock-cells','resets':'#reset-cells','power-domains':'#power-domain-cells',
      'iommus':'#iommu-cells','interconnects':'#interconnect-cells','phys':'#phy-cells',
      'mboxes':'#mbox-cells','dmas':'#dma-cells','interrupts-extended':'#interrupt-cells',
      'pwms':'#pwm-cells','io-channels':'#io-channel-cells','thermal-sensors':'#thermal-sensor-cells'}
def references(key,raw,nodes,ph):
 single=(key.endswith('-supply') or key in ('interrupt-parent','memory-region','remote-endpoint'))
 pin=bool(re.fullmatch(r'pinctrl-\d+',key))
 if key not in refs and not single and not pin:return None
 try:
  arr=cells(raw);pos=0;vals=[]
  while pos<len(arr):
   handle=arr[pos];pos+=1
   if handle==0:vals.append({'null':True});continue
   if handle not in ph:return {'state':'UNRESOLVED','handle':hex(handle)}
   dst=ph[handle];argc=0
   if key in refs:
    v=nodes[dst].get(refs[key]);args=cells(v) if v is not None else []
    if len(args)!=1 or args[0]>32:return {'state':'MISSING_PROVIDER_CELLS','supplier':dst}
    argc=args[0]
   if pos+argc>len(arr):return {'state':'INVALID_ARGUMENTS','supplier':dst}
   vals.append({'supplier':dst,'args':arr[pos:pos+argc],'supplier_enabled':status(nodes,dst)});pos+=argc
  return {'state':'RESOLVED','items':vals}
 except (ValueError,struct.error):return {'state':'INVALID_CELLS'}
def desc(raw):
 x={'bytes':len(raw),'sha256':sha(raw)}
 if not raw:x['kind']='boolean';return x
 if raw[-1:]==b'\0' and all(c==0 or 32<=c<127 for c in raw):x.update(kind='strings',value=strs(raw)[:40])
 elif len(raw)%4==0:
  vals=cells(raw);x.update(kind='cells',value=[hex(v) for v in vals[:64]],truncated=len(vals)>64)
 else:x.update(kind='bytes',hex_prefix=raw[:64].hex(),truncated=len(raw)>64)
 return x
prior=j(116);c=j(115);buildinfo=j(101)
if prior['kernel_release']!=c['kernel_release'] or not prior['candidate_sha256_match'] or not prior['native_drm_sha256_match']:raise ValueError('FB116 validation incomplete')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=buildinfo['image_sha256'] or digest(build/'Module.symvers')!=buildinfo['module_symvers_sha256']:raise ValueError('kernel build changed')
candidate=pathlib.Path(c['candidate_path'])
if not candidate.is_file() or digest(candidate)!=c['candidate_sha256']:raise ValueError('FB115 candidate changed')
blobs={'native':get(97,'merged.NOT-FLASHABLE.dtb'),'stock':get(90,'stock-merged.dtb')}
if {n:sha(v) for n,v in blobs.items()}!=j(98,'input-sha256.json'):raise ValueError('DTB differs from FB98')
for n in blobs:
 if sha(blobs[n])!=prior[n+'_dtb_sha256']:raise ValueError('DTB differs from FB116')
nodes={n:parse(v) for n,v in blobs.items()}; ph={n:phandle_map(v) for n,v in nodes.items()}
display=j(116,'display-dt-review.json')
paths=set()
for label in ('native','stock'):
 paths.update(x['path'] for x in display[label]['related_display_nodes'])
 paths.update(x['path'] for x in display[label]['direct_alias_matches'])
if not paths:raise ValueError('FB116 display nodes unavailable')
rows=[]; counts={'only_stock_nodes':0,'only_native_nodes':0,'common_nodes':0,'common_nodes_with_raw_differences':0,'raw_property_differences':0,'reference_semantic_differences':0,'reference_unresolved_sides':0}
for path in sorted(paths):
 a=nodes['stock'].get(path);b=nodes['native'].get(path)
 if a is None or b is None:
  side='only_native' if a is None else 'only_stock';counts[side+'_nodes']+=1
  v=b if a is None else a;rows.append({'path':path,'presence':side,'compatible':strs(v.get('compatible',b'')),'enabled':status(nodes['native' if a is None else 'stock'],path)})
  continue
 counts['common_nodes']+=1;changes=[]
 for key in sorted(set(a)|set(b)):
  av=a.get(key);bv=b.get(key)
  if av==bv:continue
  counts['raw_property_differences']+=1
  item={'property':key,'stock':desc(av) if av is not None else None,'native':desc(bv) if bv is not None else None}
  if key in ('phandle','linux,phandle'):item['note']='phandle identifier may be renumbered; compare references semantically'
  if av is not None and bv is not None:
   ar=references(key,av,nodes['stock'],ph['stock']);br=references(key,bv,nodes['native'],ph['native'])
   if ar is not None:
    item.update(stock_reference=ar,native_reference=br)
    if ar.get('state')!='RESOLVED' or br.get('state')!='RESOLVED':counts['reference_unresolved_sides']+=int(ar.get('state')!='RESOLVED')+int(br.get('state')!='RESOLVED')
    elif ar!=br:counts['reference_semantic_differences']+=1
  changes.append(item)
 if changes:
  counts['common_nodes_with_raw_differences']+=1
  rows.append({'path':path,'presence':'both','stock_enabled':status(nodes['stock'],path),'native_enabled':status(nodes['native'],path),'changes':changes})
save('display-dt-differences.json',{'counts':counts,'nodes':rows,'qualification':'Raw differences, including values and names, do not establish which binding is correct. Some phandle types are not decoded.'})
# Optional source is supplied explicitly. Never infer that source matches the stock
# executable merely from filenames or strings; do not invoke build tools.
source=os.environ.get('TAOYAO_INIT_SOURCE');hits=[];files=0;truncated=False
if source:
 root=pathlib.Path(source)
 if not root.is_dir():raise FileNotFoundError('TAOYAO_INIT_SOURCE is not a directory')
 for p in sorted(root.rglob('*')):
  if p.is_symlink() or not p.is_file() or p.suffix not in ('.cpp','.cc','.c','.h','.hpp','.rc'):continue
  files+=1
  if files>5000:truncated=True;break
  if p.stat().st_size>1024*1024:continue
  for num,line in enumerate(p.read_text(errors='replace').splitlines(),1):
   if re.search(r'modules\.load|/lib/modules|/vendor/lib/modules|/odm/lib/modules|uname\(|utsname|LoadKernelModules|Modprobe',line,re.I):
    hits.append({'path':str(p.relative_to(root)),'line':num,'text':line.strip()[:500]})
    if len(hits)>=1000:truncated=True;break
  if truncated:break
init=j(116,'init-path-review.json')
save('init-path-investigation.json',{'binary_string_evidence':init['binary_string_evidence'],
 'source_supplied':bool(source),'source_path':source,'source_files_examined':files,'source_hits':hits,'truncated':truncated,
 'source_matches_stock_init_verified':False,'first_stage_path_verified':False,
 'note':'String matches or optional source lines do not prove this stock binary follows a given search path.'})
summary={'kernel_release':c['kernel_release'],'candidate_sha256_match':True,'dtb_hashes_match':True,'display_dt_comparison':counts,
 'init_source_supplied':bool(source),'init_source_hit_count':len(hits),'init_source_matches_stock_verified':False,
 'first_stage_path_verified':False,'display_dt_compatible_verified':False,'display_firmware_verified':False,
 'display_hardware_verified':False,'boot_compatibility_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'build_performed':False,'source_changes':0,'stock_images_modified':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC DISPLAY DT COMPARISON; INIT PATH UNVERIFIED; NOT FLASHABLE\n')
print(f"FB117: display nodes compared={len(paths)}; changed common nodes={counts['common_nodes_with_raw_differences']}; init source={'provided' if source else 'not provided'}; path=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
