#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB133-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch133-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',121:'f6dBa1RD',132:'j2T0fdpR'}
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
def rename_record(record,name):
 # Keep every newc metadata field except namesize; retain the exact payload.
 fields=[int(record[6+i*8:14+i*8],16) for i in range(13)]
 raw=name.encode()+b'\0'
 if len(raw)>4096:raise ValueError('destination name too long')
 size=fields[6];oldoff=align(110+fields[11]);payload=record[oldoff:oldoff+size]
 fields[11]=len(raw)
 header=record[:6]+b''.join(f'{v:08x}'.encode() for v in fields)+raw
 return header+b'\0'*((-len(header))%4)+payload+b'\0'*((-len(payload))%4)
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
fb121,fb132,review,fb101,fb103=(j(121),j(132),j(132,'directory-selection-review.json'),j(101),j(103))
release=fb121['kernel_release']
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release):raise ValueError('invalid kernel release')
if any(x['kernel_release']!=release for x in (fb132,review,fb101,fb103)):raise ValueError('kernel release mismatch')
if not (fb121['depmod_pass'] and fb132['static_major_minor_filter_verified'] and fb132['stock_init_hash_match'] and fb132['candidate_sha256_match'] and review['static_filter_verified']):
 raise ValueError('FB121/132 validation missing')
if fb132['observed_primary_eligible'] or fb132['eligible_version_directories']!=0 or fb132['root_manifest_entries']!=0:raise ValueError('FB132 expected mismatch was not established')
old='lib/modules/5.4-gki';new='lib/modules/'+release
if review['proposed_native_directory']!='/'+new or not review['proposed_name_eligible'] or version_pair(release)==version_pair('5.4-gki'):raise ValueError('FB132 proposed path mismatch')
# Reuse actual compiled Image, configuration and module CRC baseline without rebuilding.
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('kernel build artifacts changed')
release_file=build/'include/config/kernel.release'
if release_file.is_file() and release_file.read_text().strip()!=release:raise ValueError('build kernel.release mismatch')
source=pathlib.Path(fb121['candidate_path'])
if not source.is_file() or digest(source)!=fb121['candidate_sha256']:raise ValueError('FB121 candidate changed')
with gzip.open(source,'rb') as z:blob=z.read(MAX+1)
if len(blob)>MAX:raise ValueError('candidate exceeds inspection limit')
entries,order,trailer=parse(blob)
del blob
for n in ('lib','lib/modules',old):
 if n not in entries or not stat.S_ISDIR(entries[n]['mode']):raise ValueError('expected physical directory missing: '+n)
if any(n==new or n.startswith(new+'/') for n in entries):raise ValueError('destination already present')
records=j(121,'module-order.json')
if len(records)!=fb121['native_modules'] or len(records)!=fb132['native_modules']:raise ValueError('FB121/132 module inventory mismatch')
load,deps,soft=check_manifest(entries,old,records,release)
moved={n:new+n[len(old):] for n in order if n==old or n.startswith(old+'/')}
for n in moved:
 if not (stat.S_ISDIR(entries[n]['mode']) or stat.S_ISREG(entries[n]['mode'])):raise ValueError('unsupported special entry in moved tree: '+n)
# Do not silently relocate paths referenced elsewhere by init scripts or symlinks.
stale=[]
for n,e in entries.items():
 if stat.S_ISLNK(e['mode']) and (b'5.4-gki' in e['data']):stale.append(n)
 elif stat.S_ISREG(e['mode']) and not n.endswith('.ko') and len(e['data'])<=4*1024*1024:
  data=e['data']
  if b'\0' not in data and b'5.4-gki' in data:stale.append(n)
save('legacy-path-references.json',{'text_or_symlink_references':stale,'scope':'Candidate standalone ramdisk; text <=4 MiB and symlink contents only.'})
if stale:raise ValueError('stale version path references require manual review')
merged=b''.join(rename_record(entries[n]['record'],moved[n]) if n in moved else entries[n]['record'] for n in order)+trailer
after,neworder,_=parse(merged)
if neworder!=[moved.get(n,n) for n in order]:raise ValueError('archive order changed')
for n in order:
 v=after[moved.get(n,n)];original=entries[n]
 if n in moved:
  h=lambda r:[r[6+i*8:14+i*8] for i in range(13) if i!=11]
  if h(v['record'])!=h(original['record']) or v['data']!=original['data']:raise ValueError('relocated content or metadata changed: '+n)
 elif v['record']!=original['record']:raise ValueError('unrelated archive record changed: '+n)
if any(n==old or n.startswith(old+'/') for n in after):raise ValueError('old directory remains')
eligible=[n for n,e in after.items() if n.startswith('lib/modules/') and '/' not in n[len('lib/modules/'):] and stat.S_ISDIR(e['mode']) and version_pair(n.split('/')[-1])==version_pair(release)]
if eligible!=[new]:raise ValueError('new directory is not the unique matching directory')
newload,newdeps,newsoft=check_manifest(after,new,records,release)
if (newload,newdeps,newsoft)!=(load,deps,soft):raise ValueError('manifest changed during relocation')
# Independently verify the relocated module set with depmod and module vermagic.
# Use a private temporary directory; never install modules into WSL or the device.
checks=[]
full=pathlib.Path(fb103['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
with tempfile.TemporaryDirectory(prefix='fb133-depmod-') as tmp:
 root=pathlib.Path(tmp);v=root/'lib/modules'/release;v.mkdir(parents=True)
 for n in load:
  p=v/n;p.write_bytes(after[new+'/'+n]['data'])
  q=subprocess.run(['modinfo','-F','vermagic',str(p)],capture_output=True,text=True,timeout=20)
  if q.returncode or not q.stdout.split() or q.stdout.split()[0]!=release:raise ValueError('vermagic mismatch: '+n)
 for name in ('modules.builtin','modules.builtin.modinfo'):
  if (full/name).is_file():shutil.copyfile(full/name,v/name)
 (v/'modules.order').write_text('\n'.join(load)+'\n')
 for label,opts in [('generate',[]),('versions',['-e','-E',str(build/'Module.symvers')]),('symbols',['-e','-F',str(build/'System.map')])]:
  q=subprocess.run(['depmod','-a','-b',str(root),*opts,release],capture_output=True,text=True,timeout=120)
  log=q.stdout+q.stderr;(out/f'depmod-{label}.log').write_text(log)
  errors=[l for l in log.splitlines() if re.search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',l,re.I)]
  checks.append({'name':label,'returncode':q.returncode,'diagnostics':errors,'pass':q.returncode==0 and not errors})
 save('depmod-checks.json',checks)
 if not all(x['pass'] for x in checks):raise ValueError('depmod failed')
 actual={}
 for line in (v/'modules.dep').read_text().splitlines():
  left,sep,right=line.partition(':')
  if not sep:raise ValueError('unexpected depmod output')
  n=pathlib.PurePosixPath(left.strip()).name
  if n in actual:raise ValueError('duplicate depmod provider')
  actual[n]={pathlib.PurePosixPath(x).name for x in right.split()}
 if actual!=newdeps:raise ValueError('independent depmod closure differs from manifest')
# Publish the isolated archive only after all checks complete.
dest=stage/out.name;dest.mkdir();archive=dest/'vendor-ramdisk-native-release.NOT-FLASHABLE.cpio.gz'
temp=archive.with_suffix('.tmp')
try:
 with temp.open('wb') as f:
  with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write(merged)
 with gzip.open(temp,'rb') as z:
  if z.read(MAX+1)!=merged:raise ValueError('gzip roundtrip failed')
 os.replace(temp,archive)
finally:
 if temp.exists():temp.unlink()
summary={'kernel_release':release,'candidate_path':str(archive),'candidate_sha256':digest(archive),'source_candidate_sha256':fb121['candidate_sha256'],
 'old_module_directory':'/'+old,'new_module_directory':'/'+new,'matching_version_directories':eligible,'native_modules':len(load),'native_hashes_preserved':True,
 'manifest_order_preserved':True,'hard_dependency_edges':sum(map(len,deps.values())),'soft_dependency_edges':len(soft),
 'vermagic_pass':True,'depmod_pass':True,'unrelated_entries_preserved':True,'relocated_entry_count':len(moved),'static_directory_filter_pass':True,
 'runtime_module_loading_verified':False,'first_stage_runtime_verified':False,'android_init_integrated':False,'flash_ready':False,
 'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);save('module-order.json',records)
save('integration-review.json',{'new_directory':'/'+new,'static_directory_eligibility':'PASS','unchanged_root_manifest':True,
 'directory_selection_limit':'Matching major/minor in FB132 is a static filter, not runtime proof.',
 'remaining':['Generic and vendor ramdisk combined layout review','Stock init actual first-stage loading and fallback behavior','UFS, display, FBE runtime validation','Boot image packaging and device validation']})
(out/'status').write_text('RELOCATED NATIVE RAMDISK; STATIC VALIDATION PASS; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB133: modules={len(load)}; directory={new}; depmod=PASS; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
