#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch118-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,struct,re,time,os
base,build,kernel,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={90:'xolXS2GN',97:'q6mgyv5u',98:'iHn209ZR',100:'BjBg7GUq',101:'yqXHhGg6',115:'tkkEVLoy',116:'ZVFojWwr',117:'Pwmn1apm'}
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
previous=j(117);last=j(115);last116=j(116);buildinfo=j(101)
release=last['kernel_release']
if previous['kernel_release']!=release or last116['kernel_release']!=release or not previous['dtb_hashes_match']:raise ValueError('FB117 baseline incomplete')
if not kernel.is_dir():raise FileNotFoundError('kernel source directory missing')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=buildinfo['image_sha256'] or digest(build/'Module.symvers')!=buildinfo['module_symvers_sha256']:raise ValueError('kernel build changed')
candidate=pathlib.Path(last['candidate_path'])
if not candidate.is_file() or digest(candidate)!=last['candidate_sha256']:raise ValueError('FB115 candidate changed')
blobs={'native':get(97,'merged.NOT-FLASHABLE.dtb'),'stock':get(90,'stock-merged.dtb')}
if {n:sha(v) for n,v in blobs.items()}!=j(98,'input-sha256.json'):raise ValueError('DTB differs from FB98')
for n in blobs:
 if sha(blobs[n])!=last116[n+'_dtb_sha256']:raise ValueError('DTB differs from FB116')
nodes={n:parse(v) for n,v in blobs.items()}; ph={n:phandle_map(v) for n,v in nodes.items()}
path='/soc/qcom,mdss_mdp@ae00000'
if any(path not in v for v in nodes.values()):raise ValueError('display controller node missing')
# Numeric arguments are interpreted only within their matching provider; equal
# numbers in different providers are not treated as identical clock IDs.
rows={}
for label,tree in nodes.items():
 p=tree[path];result={}
 for prop,nameprop,width in [('clocks','clock-names',1),('interconnects','interconnect-names',2)]:
  names=strs(p.get(nameprop,b'')); raw=p.get(prop)
  if raw is None:result[prop]={'present':False,'names':names};continue
  decoded=references(prop,raw,tree,ph[label]); row={'present':True,'names':names,'references':decoded,'binding_arity_verified':False}
  if decoded and decoded.get('state')=='RESOLVED':
   items=decoded['items']; row['name_endpoint_count_matches']=len(items)==width*len(names)
   row['grouping_assumption']='one clock per name' if width==1 else 'two endpoints per path name'
   if row['name_endpoint_count_matches']:
    row['named_groups']=[{'name':name,'endpoints':items[i*width:(i+1)*width]} for i,name in enumerate(names)]
    row['provider_compatibles']={x['supplier']:strs(tree[x['supplier']].get('compatible',b'')) for x in items if 'supplier' in x}
  result[prop]=row
 result['enabled']=status(tree,path);result['compatible']=strs(p.get('compatible',b''));rows[label]=result
save('display-resource-bindings.json',{'node':path,'dt':rows,
 'qualification':'Decoded phandle endpoints and name counts are structural checks only; argument namespaces and driver semantics must be verified per provider.'})
# Source evidence is bounded to relevant kernel directories. The current source
# tree is inspected as-is; report identities and do not claim it matches the build.
roots=['include/dt-bindings/clock','include/dt-bindings/interconnect','drivers/clk/qcom','drivers/interconnect/qcom','techpack/display/msm','drivers/gpu/drm/msm']
source_report={'kernel_root':str(kernel),'source_matches_built_objects_verified':False,'roots':{},'matching_driver_lines':[],
               'numeric_header_candidates':{},'limits_reached':False}
needles=set()
for dt in rows.values():
 for res in dt.values():
  if not isinstance(res,dict):continue
  needles.update(res.get('names',[]))
  for group in res.get('named_groups',[]):
   for e in group['endpoints']:
    for value in e.get('args',[]):needles.add(value)
number_hits={str(n):[] for n in sorted(x for x in needles if isinstance(x,int))}
string_needles=sorted(x for x in needles if isinstance(x,str) and x)
scanned=0
for rel in roots:
 root=kernel/rel; state={'present':root.is_dir(),'files_scanned':0,'skipped_large':0};source_report['roots'][rel]=state
 if not root.is_dir():continue
 for dirpath,dirs,files in os.walk(root,followlinks=False):
  dirs[:]=sorted(d for d in dirs if not (pathlib.Path(dirpath)/d).is_symlink())
  for filename in sorted(files):
   p=pathlib.Path(dirpath)/filename
   if p.is_symlink() or p.suffix not in ('.h','.c','.yaml','.txt'):continue
   if p.stat().st_size>1024*1024:state['skipped_large']+=1;continue
   scanned+=1;state['files_scanned']+=1
   if scanned>12000:source_report['limits_reached']=True;break
   for num,line in enumerate(p.read_text(errors='replace').splitlines(),1):
    if rel.startswith('include/dt-bindings'):
     m=re.match(r'^\s*#\s*define\s+([A-Za-z_]\w*)\s+\(?\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*\)?(?:\s|$)',line)
     if m:
      val=int(m.group(2),16 if m.group(2).lower().startswith('0x') else 10)
      if str(val) in number_hits and len(number_hits[str(val)])<80:number_hits[str(val)].append({'path':str(p.relative_to(kernel)),'line':num,'symbol':m.group(1)})
    elif any(x in line for x in string_needles):
     if len(source_report['matching_driver_lines'])<500:source_report['matching_driver_lines'].append({'path':str(p.relative_to(kernel)),'line':num,'text':line.strip()[:400]})
     else:source_report['limits_reached']=True
  if scanned>12000:break
 if scanned>12000:break
source_report['numeric_header_candidates']=number_hits
source_report['numeric_candidate_note']='Same numeric constants can belong to unrelated bindings. No provider-to-header mapping or stock source identity is proven.'
save('kernel-source-evidence.json',source_report)
summary={'kernel_release':release,'candidate_sha256_match':True,'dtb_hashes_match':True,'node':path,
 'stock_clock_names':len(rows['stock']['clocks']['names']),'native_clock_names':len(rows['native']['clocks']['names']),
 'stock_interconnect_names':len(rows['stock']['interconnects']['names']),'native_interconnect_names':len(rows['native']['interconnects']['names']),
 'native_clock_names_endpoint_count_matches':rows['native']['clocks'].get('name_endpoint_count_matches',False),
 'native_interconnect_names_endpoint_count_matches':rows['native']['interconnects'].get('name_endpoint_count_matches',False),
 'kernel_files_scanned':scanned,'driver_line_hits':len(source_report['matching_driver_lines']),
 'source_matches_built_objects_verified':False,'stock_clock_binding_verified':False,'native_clock_binding_verified':False,
 'stock_interconnect_binding_verified':False,'native_interconnect_binding_verified':False,'init_path_verified':False,
 'display_hardware_verified':False,'boot_compatibility_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'source_changes':0,'build_performed':False,'stock_images_modified':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC RESOURCE REVIEW; DRIVER BINDING AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB118: clocks={summary['stock_clock_names']}/{summary['native_clock_names']}; interconnects={summary['stock_interconnect_names']}/{summary['native_interconnect_names']}; driver lines={summary['driver_line_hits']}; runtime=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
