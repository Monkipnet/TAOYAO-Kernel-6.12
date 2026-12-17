#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB115-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch115-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,heapq,subprocess,tempfile,shutil
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',108:'qm6rfBxM',113:'moba0f90',114:'XyK52gow'}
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
def entry(name,mode,content,ino):
 n=name.encode()+b'\0'; fields=[ino,mode,0,0,1,0,len(content),0,0,0,0,len(n),0]
 a=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n
 return a+b'\0'*((-len(a))%4)+content+b'\0'*((-len(content))%4)
previous,review,abi_review,full,baseline=(j(113),j(114),j(114,'secondary-module-abi-review.json'),j(103),j(101))
release=previous['kernel_release']
if any(x['kernel_release']!=release for x in (review,full)):raise ValueError('kernel release mismatch')
if not abi_review['native_static_abi_review_pass'] or abi_review['missing_graph_modules'] or abi_review['dependency_cycles']:raise ValueError('FB114 DRM validation incomplete')
if not full['depmod_pass'] or not previous['gzip_roundtrip_pass']:raise ValueError('previous stage not validated')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=baseline['image_sha256'] or digest(build/'Module.symvers')!=baseline['module_symvers_sha256']:raise ValueError('kernel artifacts changed')
oldpath=pathlib.Path(previous['candidate_path'])
if not oldpath.is_file() or digest(oldpath)!=previous['candidate_sha256']:raise ValueError('FB113 candidate changed')
with gzip.open(oldpath,'rb') as z: old=z.read(MAX+1)
if len(old)>MAX:raise ValueError('candidate too large')
a,original_order,trailer=parse(old); target=previous['replacement_path']
if target!='lib/modules/5.4-gki':raise ValueError('unexpected FB113 layout')
stockpath='lib/modules/msm_drm.ko';second='lib/modules/modules.load'
if stockpath not in a or sha(a[stockpath]['data'])!=abi_review['stock_sha256']:raise ValueError('stock secondary module mismatch')
if second not in a:raise ValueError('secondary list missing')
lines=[x.split('#',1)[0].strip() for x in a[second]['data'].decode().splitlines() if x.split('#',1)[0].strip()]
if len(lines)!=1 or norm(lines[0])!='msm_drm':raise ValueError('secondary list changed or has additional modules')
oldrecords=j(108,'native-first-stage-inventory.json'); oldmods={x['module']:x for x in oldrecords}
if len(oldmods)!=previous['native_modules']:raise ValueError('FB108 module inventory mismatch')
for n,r in oldmods.items():
 p=target+'/'+r['file']
 if p not in a or sha(a[p]['data'])!=r['sha256']:raise ValueError('FB113 module changed '+n)
lib=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
abi={x['module']:x for x in j(101,'native-module-abi.json')}
for x in j(103,'external-abi.json'):
 if x['name'] in abi:raise ValueError('ambiguous ABI provider')
 abi[x['name']]=x
graph={}; paths={}
for line in (lib/'modules.dep').read_text().splitlines():
 l,sep,r=line.partition(':')
 if not sep:continue
 p=pathlib.PurePosixPath(l)
 if p.is_absolute() or '..' in p.parts:raise ValueError('unsafe module path')
 n=norm(l)
 if n in graph:raise ValueError('duplicate module provider')
 graph[n]=[norm(x) for x in r.split()];paths[n]=p
if len(graph)!=full['module_total']:raise ValueError('module tree changed')
builtin={norm(x) for x in (lib/'modules.builtin').read_text().splitlines() if x.strip()}
soft={}
if (lib/'modules.softdep').is_file():
 for line in (lib/'modules.softdep').read_text().splitlines():
  p=line.split()
  if len(p)<2 or p[0]!='softdep':continue
  pre=[];post=[];group=None
  for x in p[2:]:
   if x=='pre:':group=pre
   elif x=='post:':group=post
   elif group is not None:group.append(norm(x))
   else:raise ValueError('invalid softdep')
  soft[norm(p[1])]=(pre,post)
selected=set(oldmods)|{'msm_drm'}; todo=list(selected)
while todo:
 n=todo.pop()
 if n in builtin:continue
 if n not in graph or n not in abi:raise ValueError('unresolved module '+n)
 for d in graph[n]+sum(soft.get(n,([],[])),[]):
  if d not in selected and d not in builtin:selected.add(d);todo.append(d)
# Preserve both hard and declared soft dependency ordering. Fail on cycles.
edges={n:set() for n in selected};degree={n:0 for n in selected}
def edge(a,b):
 if a in builtin or b in builtin:return
 if a==b:raise ValueError('self dependency '+a)
 if a not in selected or b not in selected:raise ValueError('unresolved edge')
 if b not in edges[a]:edges[a].add(b);degree[b]+=1
for n in selected:
 for d in graph[n]:edge(d,n)
 pre,post=soft.get(n,([],[]))
 for d in pre:edge(d,n)
 for d in post:edge(n,d)
rank={n:i for i,n in enumerate(oldmods)}
heap=[(rank.get(n,100000),n) for n in selected if degree[n]==0];heapq.heapify(heap);ordered=[]
while heap:
 _,n=heapq.heappop(heap);ordered.append(n)
 for d in sorted(edges[n]):
  degree[d]-=1
  if degree[d]==0:heapq.heappush(heap,(rank.get(d,100000),d))
if len(ordered)!=len(selected):raise ValueError('hard/soft dependency ordering cycle')
module_data={};names={};srcs={}
for n in ordered:
 r=abi[n]; p=lib/paths[n]
 if not p.is_file() or digest(p)!=r['sha256'] or r['problems'] or r['crc_mismatches'] or not r['arm64'] or r['vermagic'].split()[0]!=release:raise ValueError('ABI or hash mismatch '+n)
 data=p.read_bytes();name=p.name
 if name in names.values():raise ValueError('duplicate flat module filename')
 names[n]=name;module_data[n]=data;srcs[n]=p
if sha(module_data['msm_drm'])!=abi_review['native_sha256']:raise ValueError('native DRM changed')
# Independently re-run depmod against current Module.symvers for the candidate set.
checks=[]
with tempfile.TemporaryDirectory(prefix='fb115-depmod-') as tmp:
 root=pathlib.Path(tmp);v=root/'lib/modules'/release;v.mkdir(parents=True)
 for n in ordered:
  dest=v/paths[n];dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(srcs[n],dest)
 for name in ('modules.builtin','modules.builtin.modinfo'):
  if (lib/name).is_file():shutil.copyfile(lib/name,v/name)
 (v/'modules.order').write_text('\n'.join(str(paths[n]) for n in ordered)+'\n')
 for label,opts in [('generate',[]),('versions',['-e','-E',str(build/'Module.symvers')]),('symbols',['-e','-F',str(build/'System.map')])]:
  if label=='symbols' and not (build/'System.map').is_file():raise ValueError('System.map missing')
  p=subprocess.run(['depmod','-a','-b',str(root),*opts,release],capture_output=True,text=True)
  text=p.stdout+p.stderr;(out/f'depmod-{label}.log').write_text(text)
  errors=[l for l in text.splitlines() if __import__('re').search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',l,__import__('re').I)]
  checks.append({'name':label,'returncode':p.returncode,'diagnostics':errors,'pass':p.returncode==0 and not errors})
 if not all(x['pass'] for x in checks):
  save('depmod-checks.json',checks);raise ValueError('candidate depmod verification failed')
 generated=v/'modules.dep'
 if not generated.is_file():raise ValueError('depmod inventory missing')
 got={}
 for line in generated.read_text().splitlines():
  l,sep,r=line.partition(':')
  if sep:got[norm(l)]=[norm(d) for d in r.split()]
 if set(got)!=selected or any(set(got[n])!={d for d in graph[n] if d in selected} for n in selected):raise ValueError('candidate depmod closure mismatch')
save('depmod-checks.json',checks)
new={target+'/'+names[n]:module_data[n] for n in ordered}
new[target+'/modules.load']=('\n'.join(names[n] for n in ordered)+'\n').encode()
new[target+'/modules.dep']=('\n'.join(names[n]+': '+' '.join(names[d] for d in graph[n] if d in selected) for n in ordered)+'\n').encode()
softlines=[]
for n in ordered:
 pre,post=soft.get(n,([],[])); pre=[x for x in pre if x in selected];post=[x for x in post if x in selected]
 if pre or post:softlines.append('softdep '+n+(' pre: '+' '.join(pre) if pre else '')+(' post: '+' '.join(post) if post else ''))
new[target+'/modules.softdep']=('\n'.join(softlines)+'\n' if softlines else '').encode()
# Candidate assumption: load native DRM from primary list, remove incompatible
# stock DRM and its sole entry from the secondary list. Runtime path is unproven.
new[second]=b''
remove={x for x in a if x.startswith(target+'/')}|{stockpath,second}
groups=collections.defaultdict(set)
for n,v in a.items():
 if stat.S_ISREG(v['mode']) and v['nlink']>1:groups[(v['dev'],v['ino'])].add(n)
if any(g&remove and g-remove for g in groups.values()):raise ValueError('hardlink crosses replacement boundary')
ino=max((x['ino'] for x in a.values()),default=0)+1
if ino+len(new)>=0xffffffff:raise ValueError('inode overflow')
merged=b''.join(a[n]['record'] for n in original_order if n not in remove)+b''.join(entry(n,stat.S_IFREG|0o644,data,ino+i) for i,(n,data) in enumerate(sorted(new.items())))+trailer
c,_,_=parse(merged)
if set(c)!=(set(a)-remove)|set(new) or any(c[n]['record']!=a[n]['record'] for n in set(a)-remove) or any(c[n]['data']!=d for n,d in new.items()):raise ValueError('candidate roundtrip mismatch')
candidate=stage/out.name;candidate.mkdir();archive=candidate/'vendor-ramdisk-native-drm.NOT-FLASHABLE.cpio.gz'
with archive.open('wb') as f:
 with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write(merged)
with gzip.open(archive,'rb') as z: verify=z.read(MAX+1)
if verify!=merged:raise ValueError('compressed roundtrip failed')
added=[n for n in ordered if n not in oldmods]
summary={'kernel_release':release,'candidate_path':str(archive),'candidate_sha256':digest(archive),'native_modules':len(ordered),
 'native_added':added,'native_drm_in_primary_list':True,'stock_secondary_drm_removed':True,'secondary_list_emptied':True,
 'unmodified_entries_preserved':True,'depmod_pass':True,'runtime_module_path_confirmed':False,'android_init_integrated':False,
 'device_tree_display_compatible_verified':False,'hardware_display_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);save('module-order.json',[{'module':n,'file':names[n],'sha256':sha(module_data[n])} for n in ordered])
save('integration-assumptions.json',{'primary_path':target,'primary_path_runtime_confirmed':False,'secondary_list_emptied':True,
 'reason':'Move native msm_drm to reviewed primary manifest to avoid loading stock 5.4 module',
 'blockers':['init selection of primary directory unverified','native DRM DT/display/firmware and hardware unverified','legacy features and FBE unverified','vendor boot packaging and boot not tested']})
(out/'status').write_text('ISOLATED NATIVE DRM CANDIDATE; RUNTIME REVIEW REQUIRED; NOT FLASHABLE\n')
print(f'FB115: native modules={len(ordered)}; added={len(added)}; depmod=PASS; init path=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
