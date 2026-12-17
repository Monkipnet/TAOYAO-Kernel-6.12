#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB140-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch140-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN'}
def get(b,n):
 s=f'K17555-fast-batch{b}-reports-{stems[b]}'; p=base/s/n
 if p.is_file():
  if p.stat().st_size>24*1024*1024: raise ValueError('oversized report')
  return p.read_bytes()
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as t:
  m=t.getmember(s+'/'+n)
  if not m.isfile() or m.size>24*1024*1024: raise ValueError('invalid report member')
  return t.extractfile(m).read()
def j(b,n='summary.json'): return json.loads(get(b,n))
def save(n,x): (out/n).write_text(json.dumps(x,indent=2)+'\n')
def sha(x): return hashlib.sha256(x).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for x in iter(lambda:f.read(1024*1024),b''): h.update(x)
 return h.hexdigest()
def norm(p): return pathlib.PurePosixPath(p).name.removesuffix('.ko').replace('-','_')
def align(n):return (n+3)&~3
MAX=256*1024*1024
def parse(data):
 pos=0; entries={}; order=[]; trailer=None
 while pos<len(data):
  if data[pos:pos+6] not in (b'070701',b'070702'):
   if data[pos]==0:pos+=1;continue
   raise ValueError('invalid cpio signature')
  start=pos
  if pos+110>len(data):raise ValueError('truncated cpio')
  magic=data[pos:pos+6]; v=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)];pos+=110
  size,ns=v[6],v[11]
  if not 1<=ns<=4096 or pos+ns>len(data):raise ValueError('invalid name')
  raw=data[pos:pos+ns]
  if not raw.endswith(b'\0'):raise ValueError('unterminated name')
  name=raw[:-1].decode();pos=align(pos+ns)
  if pos+size>len(data):raise ValueError('truncated data')
  content=data[pos:pos+size];pos=align(pos+size)
  if magic==b'070702' and sum(content)&0xffffffff!=v[12]:raise ValueError('invalid checksum')
  if name=='TRAILER!!!':trailer=data[start:pos];break
  path=pathlib.PurePosixPath(name)
  if path.is_absolute() or '..' in path.parts:raise ValueError('unsafe path')
  name=str(path)
  if name in entries:raise ValueError('duplicate cpio name '+name)
  entries[name]={'mode':v[1],'ino':v[0],'nlink':v[4],'dev':(v[7],v[8]),'data':content,'record':data[start:pos]};order.append(name)
  if len(order)>100000:raise ValueError('too many cpio entries')
 if trailer is None or any(data[pos:]):raise ValueError('missing trailer or multiple cpio archives')
 return entries,order,trailer
def version_pair(name):
 m=re.match(r'^([0-9]+)\.([0-9]+)',name)
 return tuple(map(int,m.groups())) if m else None
def check_manifest(entries,path,records,release):
 expected=[x['file'] for x in records]
 if len(expected)!=len(set(expected)) or not expected or any(pathlib.PurePosixPath(n).name!=n or not n.endswith('.ko') for n in expected):raise ValueError('invalid native module inventory')
 for r in records:
  n=path+'/'+r['file'];v=entries.get(n)
  if not v or not stat.S_ISREG(v['mode']) or sha(v['data'])!=r['sha256']:raise ValueError('native module identity mismatch: '+n)
  d=v['data']
  if len(d)<64 or d[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',d,18)[0]!=183:raise ValueError('module is not ARM64: '+n)
 actual={n[len(path)+1:] for n,v in entries.items() if n.startswith(path+'/') and n.endswith('.ko')}
 if actual!=set(expected):raise ValueError('unexpected module file inventory')
 def manifest(name):
  v=entries.get(path+'/'+name)
  if not v or not stat.S_ISREG(v['mode']):raise ValueError('manifest missing: '+name)
  return [x.strip() for x in v['data'].decode().splitlines() if x.strip() and not x.lstrip().startswith('#')]
 load=manifest('modules.load')
 if load!=expected:raise ValueError('native modules.load differs from FB121 order')
 rank={n:i for i,n in enumerate(load)}
 dependencies={}
 for line in manifest('modules.dep'):
  n,sep,ds=line.partition(':')
  n=n.strip();deps=ds.split()
  if not sep or n not in rank or n in dependencies or len(set(deps))!=len(deps):raise ValueError('invalid modules.dep record')
  for d in deps:
   if d not in rank or rank[d]>=rank[n]:raise ValueError('hard dependency missing or out of order: '+n+' <- '+d)
  dependencies[n]=set(deps)
 if set(dependencies)!=set(load):raise ValueError('modules.dep inventory mismatch')
 lookup={norm(n):n for n in load}
 if len(lookup)!=len(load):raise ValueError('ambiguous normalized module names')
 soft_edges=[]
 for line in manifest('modules.softdep'):
  parts=line.split()
  if len(parts)<3 or parts[0]!='softdep' or norm(parts[1]) not in lookup:raise ValueError('invalid softdep record')
  n=lookup[norm(parts[1])];direction=None
  for x in parts[2:]:
   if x in ('pre:','post:'):direction=x;continue
   if direction is None or norm(x) not in lookup:raise ValueError('unresolved soft dependency')
   dep=lookup[norm(x)];a,b=(dep,n) if direction=='pre:' else (n,dep)
   if rank[a]>=rank[b]:raise ValueError('soft dependency out of order')
   soft_edges.append([a,b])
 return load,dependencies,soft_edges
fb101,fb138,fb139=(j(101),j(138),j(139))
release=fb139['kernel_release']
if any(x['kernel_release']!=release for x in (fb101,fb138)) or not fb139['stock_headers_and_payload_hashes_pass'] or not fb138['security_policy_unchanged']:raise ValueError('baseline validation missing')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
vp=pathlib.Path(fb138['vendor_candidate_path']);gp=pathlib.Path(fb138['generic_candidate_path'])
for p,want in ((vp,fb138['vendor_candidate_sha256']),(gp,fb138['generic_candidate_sha256'])):
 if not p.is_file() or p.stat().st_size>MAX or digest(p)!=want:raise ValueError('candidate missing or changed')
def inflate(p):
 with gzip.open(p,'rb') as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('ramdisk too large')
 return d
vendor,_,_=parse(inflate(vp));generic,_,_=parse(inflate(gp));visible={**vendor,**generic}
policy_records=j(138,'security-policy-review.json')['policy_files_preserved']
for r in policy_records:
 if r['path'] not in visible or sha(visible[r['path']]['data'])!=r['sha256']:raise ValueError('security policy bytes changed')
context=j(139,'selinux-context-preflight.json')
for r in context['context_files']:
 if r['path'] not in visible or sha(visible[r['path']]['data'])!=r['sha256']:raise ValueError('context source bytes changed')
comparisons=context['recovery_comparisons'];recovery=j(138,'recovery-module-paths.json')
if len(comparisons)!=len(recovery) or {r['new_path'] for r in comparisons}!={r['path'] for r in recovery}:raise ValueError('FB139 context inventory differs')
for r in recovery:
 p=r['path'].lstrip('/')
 if p not in visible or sha(visible[p]['data'])!=r['sha256']:raise ValueError('isolated module changed')
# Read-only audit of existing policy. No policy rules, file labels or verification
# configuration are changed. Host tools are optional and never installed here.
pol=visible.get('sepolicy')
if not pol or not stat.S_ISREG(pol['mode']) or not pol['data']:raise ValueError('stock binary sepolicy missing')
def ctx_type(s):
 if not s:return None
 x=s.split(':')
 return x[2] if len(x)>=4 and re.fullmatch(r'[A-Za-z0-9_]+',x[2]) else None
types=sorted({t for r in comparisons for t in (ctx_type(r['old_context']),ctx_type(r['new_context'])) if t})
tools={n:shutil.which(n) for n in ('seinfo','sesearch')}
type_checks=[];rule_queries=[]
with tempfile.TemporaryDirectory(prefix='fb140-policy-') as td:
 path=pathlib.Path(td)/'sepolicy';path.write_bytes(pol['data'])
 if tools['seinfo']:
  for t in sorted(set(types)|{'init','vendor_init'}):
   q=subprocess.run([tools['seinfo'],'-t',t,str(path)],capture_output=True,text=True,timeout=30)
   # Keep only presence indicators and diagnostics; these are not permission proofs.
   present=bool(re.search(r'^\s*'+re.escape(t)+r'\s*$',q.stdout,re.M))
   type_checks.append({'type':t,'returncode':q.returncode,'listed':present,'stderr':q.stderr[-500:]})
 if tools['sesearch']:
  # Existing policy lookup for the two possible init domains; conditional rules,
  # attributes, file labels and actual execution domain remain runtime-dependent.
  for domain in ('init','vendor_init'):
   for t in types:
    q=subprocess.run([tools['sesearch'],'-A','-s',domain,'-t',t,'-c','system','-p','module_load',str(path)],capture_output=True,text=True,timeout=30)
    # Record only query status / match count. Do not generate any policy changes.
    count=sum(1 for line in q.stdout.splitlines() if line.lstrip().startswith('allow '))
    rule_queries.append({'domain_candidate':domain,'file_context_type':t,'returncode':q.returncode,'allow_matches':count,'stderr':q.stderr[-500:]})
save('selinux-compatibility-audit.json',{'policy_sha256':sha(pol['data']),'policy_unchanged':True,
 'context_comparison':dict(collections.Counter(r['comparison'] for r in comparisons)),'context_types':types,
 'available_readonly_tools':tools,'type_checks':type_checks,'existing_policy_query_counts':rule_queries,
 'runtime_permission_verified':False,'runtime_label_verified':False,'policy_changes':0,
 'qualification':'Static policy query counts and offline contexts cannot establish actual loading permission or runtime SELinux execution domain. No proposed allow rules or security changes.'})
# Decode root selection properties of exact FDT records. Never rewrite board IDs.
def root_props(d):
 if len(d)<40:raise ValueError('truncated FDT')
 magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
 if magic!=0xd00dfeed or not 40<=total<=len(d) or off+sz>total or strings+ss>total:raise ValueError('invalid FDT header')
 pos=off;depth=0;props={};seen=False
 while pos<off+sz:
  if pos+4>off+sz:raise ValueError('truncated FDT token')
  tok=struct.unpack_from('>I',d,pos)[0];pos+=4
  if tok==1:
   end=d.index(b'\0',pos,off+sz);name=d[pos:end];pos=(end+4)&~3
   if depth==0:
    if seen or name:raise ValueError('invalid root node')
    seen=True
   depth+=1
  elif tok==2:
   depth-=1
   if depth<0:raise ValueError('unbalanced FDT')
  elif tok==3:
   if not depth or pos+8>off+sz:raise ValueError('invalid FDT prop')
   n,s=struct.unpack_from('>II',d,pos);pos+=8
   if s>=ss or pos+n>off+sz:raise ValueError('invalid FDT prop range')
   end=d.index(b'\0',strings+s,strings+ss);key=d[strings+s:end].decode()
   if depth==1:
    if key in props:raise ValueError('duplicate FDT root property')
    props[key]=d[pos:pos+n]
   pos=(pos+n+3)&~3
  elif tok==4:continue
  elif tok==9:
   if depth or not seen:raise ValueError('incomplete FDT')
   return props
  else:raise ValueError('unknown FDT token')
 raise ValueError('FDT end token missing')
selectors=('qcom,msm-id','qcom,board-id','qcom,pmic-id','qcom,pmic-id-size','qcom,platform-id','qcom,soc-id','qcom,sku-id')
def describe(p):
 result={}
 for n in ('model','compatible'):
  if n in p:result[n]=[v.decode(errors='replace') for v in p[n].split(b'\0') if v]
 result['selectors']={n:([f'0x{x:08x}' for x in struct.unpack('>'+str(len(p[n])//4)+'I',p[n])] if len(p[n])%4==0 else p[n].hex()) for n in selectors if n in p}
 return result
native=get(97,'merged.NOT-FLASHABLE.dtb');stockmerged=get(90,'stock-merged.dtb');hashes=j(98,'input-sha256.json')
if sha(native)!=hashes['native'] or sha(native)!=fb139['native_dtb_sha256'] or sha(stockmerged)!=hashes['stock']:raise ValueError('DTB candidate identities changed')
np=root_props(native);smp=root_props(stockmerged)
discovery=j(107,'vendor-boot-discovery.json');refs=[x for x in discovery['candidates'] if x.get('stock_dtb_match')]
if len(refs)!=1:raise ValueError('stock DT bundle ambiguous')
ref=refs[0];stockpath=pathlib.Path(ref['path']);doff=ref['dtb_offset'];ds=ref['dtb_bytes']
if not 0<ds<=MAX or doff<0 or doff+ds>stockpath.stat().st_size:raise ValueError('invalid DTB bundle range')
with stockpath.open('rb') as f:f.seek(doff);bundle=f.read(ds)
if sha(bundle)!=fb139['stock_dtb_bundle_sha256']:raise ValueError('stock DT bundle changed')
matrix=[];matches=[];reference_props=None
for i,r in enumerate(ref['dtb_blobs']):
 o,n=r['offset'],r['bytes']
 if o<0 or n<0 or o+n>len(bundle):raise ValueError('invalid stock DT record range')
 blob=bundle[o:o+n]
 if sha(blob)!=r['sha256']:raise ValueError('stock DT record changed')
 if not blob.startswith(b'\xd0\x0d\xfe\xed'):
  matrix.append({'index':i,'sha256':r['sha256'],'bytes':n,'kind':'NON_FDT_TRAILING_RECORD'});continue
 p=root_props(blob);isref=r['sha256']==discovery.get('reference_dtb_sha256')
 if isref:reference_props=p
 keys={k for k in selectors if k in np or k in p}
 equal=bool(keys) and all(k in np and k in p and np[k]==p[k] for k in keys)
 diffs=[k for k in sorted(keys) if np.get(k)!=p.get(k)]
 comp=set(np.get('compatible',b'').split(b'\0'))&set(p.get('compatible',b'').split(b'\0'))-{b''}
 matrix.append({'index':i,'sha256':r['sha256'],'bytes':n,'kind':'FDT','prior_reference':isref,**describe(p),
  'exact_native_selector_match':equal,'different_selector_properties':diffs,'shared_compatible':[x.decode(errors='replace') for x in sorted(comp)]})
 if equal:matches.append(i)
if reference_props is None:raise ValueError('historical target stock reference not found')
refdiff=[k for k in selectors if np.get(k)!=reference_props.get(k)]
stockmerged_diff=[k for k in selectors if np.get(k)!=smp.get(k)]
# DTBO table, if present, is only an index/identifier inventory. No overlays applied.
dtbo=stockpath.parent/'dtbo.img';overlay_report={'present':dtbo.is_file(),'entries':[]}
if dtbo.is_file():
 with dtbo.open('rb') as f:
  h=f.read(32)
  if len(h)==32 and h[:4]==b'\xd7\xb7\xab\x1e':
   magic,total,hs,es,count,off,page,version=struct.unpack('>8I',h)
   if not (32<=hs<=total<=dtbo.stat().st_size and 32<=es<=4096 and count<=4096 and off>=hs and off+es*count<=total):raise ValueError('invalid stock DTBO table')
   for i in range(count):
    f.seek(off+i*es);row=f.read(es)
    size,at,idv,rev,*custom=struct.unpack_from('>8I',row)
    if size==0 or at+size>total or size>24*1024*1024:raise ValueError('invalid DTBO entry')
    f.seek(at);d=f.read(size)
    overlay_report['entries'].append({'index':i,'id':hex(idv),'rev':hex(rev),'custom':[hex(v) for v in custom],'bytes':size,'sha256':sha(d)})
   overlay_report.update(status='TABLE_PARSED',version=version,page_size=page,sha256=digest(dtbo))
  else:overlay_report['status']='UNRECOGNIZED_TABLE_HEADER'
save('stock-dtbo-review.json',overlay_report)
save('dtb-board-selection-review.json',{'native_sha256':sha(native),'native_root':describe(np),'stock_merged_root':describe(smp),
 'historical_stock_reference_sha256':discovery['reference_dtb_sha256'],'historical_stock_reference_root':describe(reference_props),'stock_bundle_records':matrix,
 'exact_native_selector_matches':matches,'native_vs_reference_selector_differences':refdiff,'native_vs_stock_merged_selector_differences':stockmerged_diff,
 'physical_device_board_identity_verified':False,'production_dtb_selected':False,
 'qualification':'Stock header/root selector comparisons and DTBO inventory are static only. Even a unique exact selector match does not establish hardware identity, overlay applicability or bootloader selection.'})
summary={'kernel_release':release,'selinux_context_comparison':dict(collections.Counter(r['comparison'] for r in comparisons)),'policy_sha256':sha(pol['data']),
 'policy_tools_available':{n:bool(p) for n,p in tools.items()},'policy_queries_completed':len(rule_queries),'policy_changes':0,'stock_fdt_records':sum(x['kind']=='FDT' for x in matrix),
 'stock_non_fdt_records':sum(x['kind']!='FDT' for x in matrix),'native_selector_exact_matches':len(matches),'native_vs_reference_selector_differences':refdiff,'native_vs_stock_merged_selector_differences':stockmerged_diff,
 'dtbo_status':overlay_report.get('status','ABSENT'),'dtbo_entries':len(overlay_report['entries']),'physical_device_board_identity_verified':False,
 'production_dtb_selected':False,'runtime_selinux_verified':False,'flash_ready':False,'boot_images_created':False,'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC BOARD MATRIX AND SELINUX AUDIT COMPLETED; PRODUCTION DTB/RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB140: stock FDT={summary['stock_fdt_records']}; exact native selectors={len(matches)}; DTBO={summary['dtbo_entries']}; policy tools={summary['policy_tools_available']}; runtime=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
