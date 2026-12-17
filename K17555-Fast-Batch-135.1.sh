#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB135.1-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch135.1-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',112:'o9n2F8Bd',133:'4AiAZSE1',134:'oaDQOk4r'}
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
fb101,fb103,fb133,fb134=(j(101),j(103),j(133),j(134))
release=fb134['kernel_release']
if any(x['kernel_release']!=release for x in (fb101,fb103,fb133)):raise ValueError('kernel release mismatch')
if not (fb101['native_abi_pass'] and fb103['depmod_pass'] and fb133['depmod_pass'] and fb134['static_layout_pass'] and fb134['stock_init_hash_match'] and fb134['combined_stream_roundtrip_pass']):raise ValueError('validated baseline missing')
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release):raise ValueError('invalid native release')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
new='lib/modules/'+release;audio_dir='vendor/lib/modules'
if fb133['new_module_directory']!='/'+new:raise ValueError('FB133 module directory mismatch')
vendor_path=pathlib.Path(fb133['candidate_path']);combined=pathlib.Path(fb134['combined_candidate_path'])
if not vendor_path.is_file() or vendor_path.stat().st_size>MAX or digest(vendor_path)!=fb133['candidate_sha256'] or fb134['vendor_sha256']!=fb133['candidate_sha256']:raise ValueError('vendor candidate changed')
if not combined.is_file() or combined.stat().st_size>MAX or digest(combined)!=fb134['combined_candidate_sha256']:raise ValueError('combined candidate changed')
vendor_raw=vendor_path.read_bytes()
with combined.open('rb') as f:
 if f.read(len(vendor_raw))!=vendor_raw:raise ValueError('combined prefix changed')
 generic_raw=f.read(MAX+1)
if len(generic_raw)>MAX or sha(generic_raw)!=fb134['generic_sha256']:raise ValueError('generic stock stream changed')
def inflate(raw):
 if not raw.startswith(b'\x1f\x8b'):raise ValueError('expected gzip')
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('expanded ramdisk exceeds limit')
 return d
vendor_data=inflate(vendor_raw);generic_data=inflate(generic_raw)
vendor,_,_=parse(vendor_data);generic,go,trailer=parse(generic_data)
if len(generic)!=fb134['generic_entries'] or len(vendor)!=fb134['vendor_entries']:raise ValueError('layout inventory changed')
primary=j(133,'module-order.json')
if len(primary)!=fb133['native_modules']:raise ValueError('primary inventory changed')
primary_load,primary_deps,primary_soft=check_manifest(vendor,new,primary,release)
primary_names={norm(x['file']):x for x in primary}
stock=j(134,'secondary-module-review.json')
targets={'adsp_loader_dlkm','apr_dlkm','q6_notifier_dlkm','q6_pdr_dlkm','snd_event_dlkm'}
stockmap={norm(r['path']):r for r in stock['modules']}
if len(stockmap)!=5 or set(stockmap)!=targets or len(stock['modules'])!=5:raise ValueError('unexpected FB134 stock audio inventory')
for name,r in stockmap.items():
 p=r['path'];x=generic.get(p)
 if p!=audio_dir+'/'+name+'.ko' or r['origin']!='generic' or r['abi_release_check']!='MISMATCH' or not x or not stat.S_ISREG(x['mode']) or x['nlink']!=1 or sha(x['data'])!=r['sha256']:raise ValueError('stock audio reference changed: '+name)
for p in ('vendor','vendor/lib',audio_dir):
 if p not in generic or not stat.S_ISDIR(generic[p]['mode']):raise ValueError('audio directory path invalid')
# Use the validated native/externally built tree, not legacy 5.4 binaries.
full=pathlib.Path(fb103['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
abi={}
for rec in j(101,'native-module-abi.json'):
 n=rec['module']
 if n in abi:raise ValueError('duplicate native ABI record')
 abi[n]=rec
native=set(abi)
for rec in j(103,'external-abi.json'):
 n=rec['name']
 if n in abi:raise ValueError('ambiguous ABI provider')
 abi[n]=rec
if not targets<=native:raise ValueError('native audio module missing')
paths={};graph={}
def safe_rel(s):
 p=pathlib.PurePosixPath(s)
 if p.is_absolute() or '..' in p.parts or not s.endswith('.ko'):raise ValueError('unsafe module path')
 return p
for line in (full/'modules.dep').read_text().splitlines():
 left,sep,right=line.partition(':')
 if not sep:raise ValueError('invalid modules.dep')
 p=safe_rel(left.strip());n=norm(str(p))
 if n in graph:raise ValueError('duplicate dependency provider')
 paths[n]=p;graph[n]=[norm(str(safe_rel(x))) for x in right.split()]
if len(graph)!=fb103['module_total']:raise ValueError('dependency inventory changed')
builtin={norm(x) for x in (full/'modules.builtin').read_text().splitlines() if x.strip()}
soft={}
soft_counts=collections.Counter();soft_records=[]
if (full/'modules.softdep').is_file():
 for line in (full/'modules.softdep').read_text().splitlines():
  x=line.split()
  if not x or x[0].startswith('#'):continue
  if len(x)<2 or x[0]!='softdep':raise ValueError('invalid softdep')
  n=norm(x[1]);pre=[];post=[];group=None
  for v in x[2:]:
   if v=='pre:':group=pre
   elif v=='post:':group=post
   elif group is None:raise ValueError('invalid softdep group')
   else:group.append(norm(v))
  soft_counts[n]+=1
  if n in soft:
   # Conservative union: retain all declared pre/post dependencies, in first-seen order.
   # The subsequent dependency closure and cycle checks still fail on contradictions.
   opre,opost=soft[n]
   soft[n]=(list(dict.fromkeys(opre+pre)),list(dict.fromkeys(opost+post)))
  else:soft[n]=(list(dict.fromkeys(pre)),list(dict.fromkeys(post)))
  soft_records.append({'module':n,'pre':pre,'post':post})
save('softdep-merge-review.json',{'records':len(soft_records),'distinct_modules':len(soft),
 'duplicate_module_count':sum(v>1 for v in soft_counts.values()),
 'duplicate_modules':[{'module':n,'records':soft_counts[n],'merged_pre':soft[n][0],'merged_post':soft[n][1]} for n in sorted(soft_counts) if soft_counts[n]>1],
 'policy':'Conservative union of declared pre/post edges, no runtime ordering inference.'})
selected=set(primary_names)|targets;todo=list(selected)
while todo:
 n=todo.pop()
 if n not in graph or n not in abi:raise ValueError('missing module/ABI provider '+n)
 for d in graph[n]+sum(soft.get(n,([],[])),[]):
  if d in builtin and d not in graph:continue
  if d not in selected:selected.add(d);todo.append(d)
edges={n:set() for n in selected};degree={n:0 for n in selected}
def edge(a,b):
 if (a in builtin and a not in graph) or (b in builtin and b not in graph):return
 if a==b or a not in selected or b not in selected:raise ValueError('invalid dependency edge')
 if b not in edges[a]:edges[a].add(b);degree[b]+=1
for n in selected:
 for d in graph[n]:edge(d,n)
 pre,post=soft.get(n,([],[]))
 for d in pre:edge(d,n)
 for d in post:edge(n,d)
rank={norm(n):i for i,n in enumerate(primary_load)}
queue=[(rank.get(n,100000),n) for n in selected if degree[n]==0];heapq.heapify(queue);ordered=[]
while queue:
 _,n=heapq.heappop(queue);ordered.append(n)
 for d in sorted(edges[n]):
  degree[d]-=1
  if degree[d]==0:heapq.heappush(queue,(rank.get(d,100000),d))
if len(ordered)!=len(selected):raise ValueError('audio dependency ordering cycle')
extra=selected-set(primary_names)
cross=[{'predecessor':a,'consumer':b} for a in sorted(extra) for b in sorted(edges[a]) if b in primary_names]
save('audio-closure-plan.json',{'stock_targets':sorted(targets),'primary_modules':len(primary_names),'closure_total':len(selected),
 'secondary_order':[n for n in ordered if n in extra],'additional_dependencies':sorted(extra-targets),
 'secondary_to_primary_edges':cross,'note':'No init scripts changed or new automatic load list installed. Order is an offline plan.'})
if cross:raise ValueError('audio dependency precedes existing first-stage module; placement review required')
if [n for n in ordered if n in primary_names]!=[norm(x) for x in primary_load]:raise ValueError('primary module order would change')
module_data={};names={};abi_review=[]
for n in ordered:
 r=abi[n];p=full/paths[n]
 if r['problems'] or r['crc_mismatches'] or not r['arm64'] or not r['vermagic'].split() or r['vermagic'].split()[0]!=release or not p.is_file() or digest(p)!=r['sha256']:raise ValueError('ABI or hash mismatch '+n)
 d=p.read_bytes()
 if len(d)<64 or d[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',d,18)[0]!=183:raise ValueError('non ARM64 module '+n)
 q=subprocess.run(['modinfo','-F','vermagic',str(p)],capture_output=True,text=True,timeout=20)
 if q.returncode or q.stdout.strip()!=r['vermagic']:raise ValueError('actual vermagic differs '+n)
 if n in primary_names:
  x=primary_names[n]
  if x['sha256']!=r['sha256'] or sha(vendor[new+'/'+x['file']]['data'])!=r['sha256']:raise ValueError('existing primary bytes differ '+n)
 names[n]=paths[n].name;module_data[n]=d
 abi_review.append({'module':n,'native':n in native,'sha256':r['sha256'],'vermagic':r['vermagic'],'previous_crc_checks':r.get('crc_checks'),'destination':('primary' if n in primary_names else 'secondary')})
if len(set(names.values()))!=len(names):raise ValueError('flat module filename collision')
save('audio-abi-review.json',abi_review)
# Recheck CRC and symbol closure of the complete staged set, independent of paths.
checks=[]
with tempfile.TemporaryDirectory(prefix='fb135-depmod-') as tmp:
 root=pathlib.Path(tmp);v=root/'lib/modules'/release;v.mkdir(parents=True)
 for n in ordered:(v/names[n]).write_bytes(module_data[n])
 for name in ('modules.builtin','modules.builtin.modinfo'):
  if (full/name).is_file():shutil.copyfile(full/name,v/name)
 (v/'modules.order').write_text('\n'.join(names[n] for n in ordered)+'\n')
 for label,opts in [('generate',[]),('versions',['-e','-E',str(build/'Module.symvers')]),('symbols',['-e','-F',str(build/'System.map')])]:
  q=subprocess.run(['depmod','-a','-b',str(root),*opts,release],capture_output=True,text=True,timeout=120)
  log=q.stdout+q.stderr;(out/f'depmod-{label}.log').write_text(log)
  errors=[l for l in log.splitlines() if re.search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',l,re.I)]
  checks.append({'name':label,'returncode':q.returncode,'diagnostics':errors,'pass':q.returncode==0 and not errors})
 save('depmod-checks.json',checks)
 if not all(x['pass'] for x in checks):raise ValueError('audio depmod verification failed')
 actual={}
 for line in (v/'modules.dep').read_text().splitlines():
  a,sep,b=line.partition(':')
  n=norm(a.strip())
  if not sep or n in actual:raise ValueError('invalid independent depmod result')
  actual[n]={norm(x) for x in b.split()}
 if set(actual)!=selected or any(actual[n]!={d for d in graph[n] if d in selected} for n in selected):raise ValueError('independent audio dependency closure mismatch')
# Replace the exact five legacy files, retain their modes, ownership and inode metadata.
# Additional dependency files are staged alongside them, but no boot ordering is assumed.
def make_record(name,content,fields,magic=b'070701'):
 fields=list(fields);raw=name.encode()+b'\0'
 fields[6]=len(content);fields[11]=len(raw);fields[12]=sum(content)&0xffffffff if magic==b'070702' else 0
 if len(raw)>4096 or any(not 0<=v<=0xffffffff for v in fields):raise ValueError('cpio metadata overflow')
 h=magic+b''.join(f'{v:08x}'.encode() for v in fields)+raw
 return h+b'\0'*((-len(h))%4)+content+b'\0'*((-len(content))%4)
def fields(rec):return [int(rec[6+i*8:14+i*8],16) for i in range(13)]
replacements={stockmap[n]['path']:module_data[n] for n in targets}
additions={audio_dir+'/'+names[n]:module_data[n] for n in extra-targets}
if any(p in vendor or p in generic for p in additions):raise ValueError('additional audio dependency path collision')
if len(additions)!=len(extra-targets):raise ValueError('duplicate secondary dependency path')
out_records=[]
for p in go:
 e=generic[p]
 if p in replacements:out_records.append(make_record(p,replacements[p],fields(e['record']),e['record'][:6]))
 else:out_records.append(e['record'])
ino=max((e['ino'] for e in generic.values()),default=0)+1
for i,(p,d) in enumerate(sorted(additions.items())):
 out_records.append(make_record(p,d,[ino+i,stat.S_IFREG|0o644,0,0,1,0,0,0,0,0,0,0,0]))
newdata=b''.join(out_records)+trailer
if len(newdata)+len(vendor_data)>MAX:raise ValueError('combined candidate exceeds limit')
after,after_order,_=parse(newdata)
if after_order!=go+sorted(additions):raise ValueError('generic entry order changed')
for p,e in generic.items():
 if p not in replacements and after[p]['record']!=e['record']:raise ValueError('unrelated generic entry modified')
 if p in replacements:
  a,b=fields(e['record']),fields(after[p]['record'])
  if any(a[i]!=b[i] for i in range(13) if i not in (6,12)) or after[p]['data']!=replacements[p]:raise ValueError('replacement metadata or bytes changed')
for p,d in additions.items():
 if after[p]['data']!=d:raise ValueError('added dependency bytes changed')
visible=dict(vendor);visible.update(after)
if check_manifest(visible,new,primary,release)!=(primary_load,primary_deps,primary_soft):raise ValueError('primary manifest changed')
initref=j(112,'init-reference-review.json');initpath=initref['resolved_archive_path']
if sha(after[initpath]['data'])!=initref['elf']['sha256'] or after['init']['record']!=generic['init']['record']:raise ValueError('stock init changed')
if {p for p in visible if p.endswith('.ko')}!={new+'/'+x['file'] for x in primary}|set(replacements)|set(additions):raise ValueError('unexpected visible module inventory')
# Identify explicit references but preserve all init, fstab and SELinux files.
refs=[]
for p,e in sorted(visible.items()):
 d=e['data']
 if not stat.S_ISREG(e['mode']) or p.endswith('.ko') or len(d)>4*1024*1024 or b'\0' in d:continue
 for i,line in enumerate(d.decode(errors='replace').splitlines(),1):
  hits=sorted(n for n in targets if n+'.ko' in line)
  if hits:refs.append({'path':p,'line':i,'modules':hits,'insmod_text':bool(re.search(r'\binsmod\b',line))})
save('audio-load-references.json',{'references':refs,'runtime_order_verified':False,'automatic_load_plan_installed':False,'qualification':'Static text references only; runtime mount substitution and module loader behavior remain unverified.'})
# Preserve the validated vendor stream exactly; produce separate generic and combined offline archives.
dest=stage/out.name;dest.mkdir()
generic_candidate=dest/'generic-ramdisk-native-audio.NOT-FLASHABLE.cpio.gz'
combined_candidate=dest/'combined-native-audio.NOT-FLASHABLE.cpio.gz'
with generic_candidate.open('wb') as f:
 with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write(newdata)
with gzip.open(generic_candidate,'rb') as z:
 if z.read(MAX+1)!=newdata:raise ValueError('generic gzip roundtrip failed')
with combined_candidate.open('wb') as f:
 f.write(vendor_raw)
 with generic_candidate.open('rb') as g:shutil.copyfileobj(g,f)
with gzip.open(combined_candidate,'rb') as z:
 if z.read(len(vendor_data))!=vendor_data or z.read(len(newdata))!=newdata or z.read(1):raise ValueError('combined roundtrip failed')
summary={'kernel_release':release,'generic_candidate_path':str(generic_candidate),'generic_candidate_sha256':digest(generic_candidate),
 'combined_candidate_path':str(combined_candidate),'combined_candidate_sha256':digest(combined_candidate),'vendor_sha256':sha(vendor_raw),
 'stock_generic_sha256':sha(generic_raw),'native_audio_replacements':len(replacements),'additional_audio_dependencies':len(additions),
 'softdep_duplicate_modules_merged':sum(v>1 for v in soft_counts.values()),'primary_modules':len(primary),'total_visible_modules':len(selected),'audio_targets_abi_pass':True,'depmod_pass':True,'stock_5_4_audio_remaining':0,
 'primary_manifest_unchanged':True,'stock_init_hash_match':True,'unrelated_generic_entries_preserved':True,'audio_load_reference_count':len(refs),
 'audio_runtime_verified':False,'first_stage_runtime_verified':False,'automatic_audio_load_order_installed':False,'flash_ready':False,
 'stock_images_modified':False,'build_performed':False,'source_changes':0,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
save('integration-review.json',{'audio_paths':sorted(replacements),'dependency_paths':sorted(additions),'secondary_load_order':[n for n in ordered if n in extra],
 'blockers':['Audio load order, runtime ADSP/APR firmware and actual device operation unverified','Boot packaging and first-stage runtime unverified','UFS, display and FBE runtime unverified'],
 'qualification':'ABI and archive closure only; existing module code semantics and audio hardware are not verified. No changes to init scripts or security policy.'})
(out/'status').write_text('NATIVE AUDIO ABI CLOSURE PASS; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB135.1: native audio={len(replacements)}; extra dependencies={len(additions)}; total={len(selected)}; depmod=PASS; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
