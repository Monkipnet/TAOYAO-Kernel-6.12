#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch126-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,subprocess,shutil,struct,os
base,k,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={119:'lQBrIf1u',123:'Fz2adu6n',124:'p61cPlPk',125:'aONZvjLn'}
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
last=j(125);prev=j(124,'compiled-interconnect-review.json');graph=j(123,'interconnect-partial-graph.json');module=pathlib.Path(prev['module_path'])
if not module.is_file():raise FileNotFoundError('provider module missing')
data=module.read_bytes()
if sha(data)!=prev['sha256'] or not last['provider_sha256_match']:raise ValueError('provider hash mismatch')
# Parse ELF64-LE section headers. No implicit architecture or struct offsets.
if len(data)<64 or data[:6]!=b'\x7fELF\x02\x01':raise ValueError('provider is not ELF64 little-endian')
shoff=struct.unpack_from('<Q',data,40)[0];shentsize,shnum,shstrndx=struct.unpack_from('<HHH',data,58)
if shentsize<64 or shnum==0 or shnum>10000 or shstrndx>=shnum or shoff+shentsize*shnum>len(data):raise ValueError('invalid ELF section table')
sections=[struct.unpack_from('<IIQQQQIIQQ',data,shoff+i*shentsize) for i in range(shnum)]
strsec=sections[shstrndx]; names=data[strsec[4]:strsec[4]+strsec[5]]
def name_at(o):
 if o>=len(names):raise ValueError('bad section name')
 end=names.find(b'\0',o)
 if end<0:raise ValueError('bad section name terminator')
 return names[o:end].decode(errors='replace')
sec_names=[name_at(x[0]) for x in sections]
# Ignore duplicated section names unless the symbol indexes the exact section.
def section_bytes(i):
 s=sections[i]
 if s[4]+s[5]>len(data):raise ValueError('invalid section range')
 return data[s[4]:s[4]+s[5]]
syms={}
for sec in sections:
 if sec[1]!=2:continue
 if sec[6]>=shnum or sec[9]!=24:raise ValueError('invalid ELF symtab')
 st=sections[sec[6]]; table=data[st[4]:st[4]+st[5]]
 for off in range(sec[4],sec[4]+sec[5],24):
  no,info,other,idx,value,size=struct.unpack_from('<IBBHQQ',data,off)
  if no>=len(table):continue
  end=table.find(b'\0',no)
  if end<0:continue
  n=table[no:end].decode(errors='replace')
  if n:syms.setdefault(n,[]).append({'section':idx,'value':value,'size':size,'type':info&15})
relocs={}
for sec in sections:
 if sec[1]!=4 or sec[9]!=24 or sec[7]>=shnum:continue
 for off in range(sec[4],sec[4]+sec[5],24):
  addr,info,addend=struct.unpack_from('<QQq',data,off);relocs.setdefault(sec[7],[]).append(addr)
# pahole derives offsets from DWARF/BTF emitted by this exact compiled module.
pahole=shutil.which('pahole');layout={};layout_status='UNAVAILABLE';output=''
if pahole:
 r=subprocess.run([pahole,'-C','qcom_icc_node',str(module)],capture_output=True,text=True)
 output=r.stdout;layout_status='OK' if r.returncode==0 and output else 'FAILED'
 (out/'pahole-qcom-icc-node.txt').write_text(output+'\n'+r.stderr)
 for line in output.splitlines():
  m=re.search(r'\b(id|num_links|links)\s*(\[[^]]+\])?\s*;\s*/\*\s*(\d+)\s+(\d+)',line)
  if m:layout[m.group(1)]={'offset':int(m.group(3)),'bytes':int(m.group(4)),'array':bool(m.group(2)),'declaration':line.strip()}
if set(layout)!={'id','num_links','links'}:layout_status='INCOMPLETE_LAYOUT'
providers=j(119,'provider-resolution.json')['providers'];defines={}
for comp,v in providers.items():
 if not comp.startswith('qcom,yupik-') or 'noc' not in comp and 'virt' not in comp:continue
 for hdr,record in v.get('direct_included_binding_headers',{}).items():
  f=k/'include'/hdr
  if not f.is_file() or sha(f.read_bytes())!=record['sha256']:raise ValueError('binding header changed '+hdr)
  for item in record['definitions']:
   m=re.match(r'^#\s*define\s+(\w+)\s+\(?\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*\)?\s*$',item['text'])
   if m:defines.setdefault(m.group(1),set()).add(int(m.group(2),16 if m.group(2).lower().startswith('0x') else 10))
route_ids={x for r in graph['routes'] for x in r.get('path',[])}; results=[]
if not route_ids or not route_ids.issubset({n['id'] for n in graph['nodes']}):raise ValueError('incomplete source route inventory')
for node in graph['nodes']:
 if node['id'] not in route_ids:continue
 row={'id':node['id'],'symbol':node['name'],'source_links':node['links'],'status':'UNVERIFIED'}
 try:
  if layout_status!='OK':raise ValueError('compiled struct layout unavailable')
  symbols=[s for s in syms.get(node['name'],[]) if s['type']==1 and s['section']<shnum]
  if len(symbols)!=1:raise ValueError('symbol missing or ambiguous')
  sym=symbols[0];sec=sections[sym['section']]
  if sec_names[sym['section']]!='.data':raise ValueError('unsupported symbol section '+sec_names[sym['section']])
  if not layout['links']['array']:raise ValueError('links is not an inline array')
  for field in ('id','num_links'):
   if layout[field]['bytes'] not in (1,2,4,8) or layout[field]['array']:raise ValueError('unsupported '+field+' type')
  start=sym['value'];size=sym['size']; content=section_bytes(sym['section'])
  if start+size>len(content):raise ValueError('symbol range outside section')
  def readfield(field):
   f=layout[field];a=start+f['offset'];b=a+f['bytes']
   if b>start+size:raise ValueError('field outside object')
   if any(a<=r<b for r in relocs.get(sym['section'],[])):raise ValueError('relocation intersects '+field)
   return content[a:b]
  ident=int.from_bytes(readfield('id'),'little');count=int.from_bytes(readfield('num_links'),'little');raw=readfield('links')
  # Link element size is accepted only from an explicit declaration.
  decl=layout['links']['declaration'];match=re.search(r'\b(u8|u16|u32|u64|__u8|__u16|__u32|__u64|unsigned int)\s+links\s*\[\s*(\d+)\s*\]',decl)
  if not match:raise ValueError('unrecognized link element type/length')
  width={'u8':1,'__u8':1,'u16':2,'__u16':2,'u32':4,'__u32':4,'unsigned int':4,'u64':8,'__u64':8}[match.group(1)];length=int(match.group(2))
  if width*length!=len(raw) or count>length or count>1024:raise ValueError('invalid link array layout/count')
  vals=[int.from_bytes(raw[i*width:(i+1)*width],'little') for i in range(count)]
  keys=[node['id']]+node['links']
  if any(len(defines.get(n,set()))!=1 for n in keys):raise ValueError('missing or ambiguous numeric ID definition')
  expected_id=next(iter(defines[node['id']]));expected=[next(iter(defines[n])) for n in node['links']]
  row.update(compiled_id=ident,expected_id=expected_id,compiled_links=vals,expected_links=expected,status='MATCH' if ident==expected_id and vals==expected else 'MISMATCH')
 except (ValueError,KeyError) as e:row['reason']=str(e)
 results.append(row)
save('compiled-edge-comparison.json',{'layout_status':layout_status,'layout':layout,'nodes':results,
 'note':'Comparison covers literal numeric links only and does not establish source-to-build identity, provider registration, or runtime routing.'})
explicit=os.environ.get('TAOYAO_INIT_SOURCE');roots=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO/ROM_WORKSPACE/system/core/init'),pathlib.Path('/root/TAOYAO/system/core/init'),pathlib.Path('/root/android/system/core/init')]
found=[str(p) for p in roots if p.is_dir() and any((p/n).is_file() for n in ('init.cpp','first_stage_init.cpp','first_stage_mount.cpp'))]
save('init-source-discovery.json',{'checked_paths':[str(x) for x in roots],'candidates':found,'source_matches_stock_verified':False,'network_download_attempted':False})
counts={s:sum(r['status']==s for r in results) for s in ('MATCH','MISMATCH','UNVERIFIED')}
summary={'kernel_release':last['kernel_release'],'provider_sha256_match':True,'layout_status':layout_status,'route_nodes':len(results),'comparison':counts,
 'init_source_candidates':len(found),'source_matches_build_verified':False,'first_stage_path_verified':False,'interconnect_runtime_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('COMPILED STRUCTURE REVIEW; RUNTIME AND INIT UNVERIFIED; NOT FLASHABLE\n')
print(f"FB126: layout={layout_status}; matches={counts['MATCH']}; mismatches={counts['MISMATCH']}; unverified={counts['UNVERIFIED']}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
