#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB134-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch134-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1'}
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
fb133,fb132,fb112,fb101=(j(133),j(132),j(112),j(101))
release=fb133['kernel_release']
if any(x['kernel_release']!=release for x in (fb132,fb112,fb101)):raise ValueError('kernel release mismatch')
if not all(fb133[k] for k in ('static_directory_filter_pass','vermagic_pass','depmod_pass','native_hashes_preserved','manifest_order_preserved')):raise ValueError('FB133 validation incomplete')
if not fb112['init_reference_valid_arm64'] or not fb112['stock_ramdisk_hash_match']:raise ValueError('FB112 init reference invalid')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release):raise ValueError('invalid native release')
new='lib/modules/'+release
if fb133['new_module_directory']!='/'+new:raise ValueError('FB133 module directory mismatch')
vendor_path=pathlib.Path(fb133['candidate_path'])
if not vendor_path.is_file() or vendor_path.stat().st_size>MAX or digest(vendor_path)!=fb133['candidate_sha256']:raise ValueError('FB133 candidate missing or changed')
vendor_raw=vendor_path.read_bytes()
def inflate(raw):
 if not raw.startswith(b'\x1f\x8b'):raise ValueError('expected gzip ramdisk')
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('expanded ramdisk exceeds limit')
 return d
vendor_data=inflate(vendor_raw)
vendor,vo,_=parse(vendor_data)
records=j(133,'module-order.json')
if len(records)!=fb133['native_modules']:raise ValueError('native module inventory mismatch')
load,deps,soft=check_manifest(vendor,new,records,release)
# Recover the exact generic gzip stream from unchanged stock boot.img.
refs=[x for x in j(111,'stock-generic-ramdisk-review.json') if x.get('parsed') and x.get('ramdisk_sha256')]
if len(refs)!=1:raise ValueError('stock generic reference ambiguous')
ref=refs[0];stock=pathlib.Path(ref['path'])
with stock.open('rb') as f:
 h=f.read(4096)
 if len(h)<1580 or h[:8]!=b'ANDROID!':raise ValueError('unsupported Android boot header')
 kernel,rs=struct.unpack_from('<II',h,8);version=struct.unpack_from('<I',h,40)[0]
 offset=4096+((kernel+4095)//4096)*4096
 if version not in (3,4) or version!=ref['header_version'] or rs!=ref['ramdisk_bytes'] or not 0<rs<=MAX or offset+rs>stock.stat().st_size:raise ValueError('invalid generic ramdisk range')
 f.seek(offset);generic_raw=f.read(rs)
if sha(generic_raw)!=ref['ramdisk_sha256']:raise ValueError('stock generic ramdisk changed')
generic_data=inflate(generic_raw);generic,go,_=parse(generic_data)
if len(generic)!=ref['entry_count'] or len(generic)!=fb112['generic_ramdisk_entry_count']:raise ValueError('generic entry inventory changed')
if len(vendor_data)+len(generic_data)>MAX:raise ValueError('combined ramdisk exceeds inspection limit')
# Model vendor first, generic second, without unpacking either onto the host.
# This is a namespace model and gzip-stream test, not a bootloader or kernel test.
merged=dict(vendor);merged.update(generic)
origin={n:'vendor' for n in vendor};origin.update({n:'generic' for n in generic})
collisions=[];layout_blockers=[]
def mode_fields(e):
 r=e['record']
 return {name:int(r[6+i*8:14+i*8],16) for i,name in ((1,'mode'),(2,'uid'),(3,'gid'))}
for n in sorted(set(vendor)&set(generic)):
 a,b=vendor[n],generic[n];at,bt=stat.S_IFMT(a['mode']),stat.S_IFMT(b['mode'])
 same=at==bt;isdir=stat.S_ISDIR(a['mode']) and stat.S_ISDIR(b['mode'])
 metadata_equal=mode_fields(a)==mode_fields(b)
 equal=a['data']==b['data']
 collisions.append({'path':n,'vendor_mode':oct(a['mode']),'generic_mode':oct(b['mode']),'type_match':same,
  'both_directories':isdir,'ownership_mode_equal':metadata_equal,'payload_equal':equal,'model_winner':'generic'})
 if not same:layout_blockers.append('type collision: '+n)
 elif not isdir and (not equal or not metadata_equal or a['nlink']>1 or b['nlink']>1):layout_blockers.append('non-directory collision: '+n)
# A file under a symlink/non-directory parent is not representable by a simple overlay.
for n in merged:
 p=pathlib.PurePosixPath(n)
 for parent in p.parents:
  key=str(parent)
  if key=='.':continue
  if key not in merged:layout_blockers.append('missing parent: '+key+' for '+n)
  elif not stat.S_ISDIR(merged[key]['mode']):layout_blockers.append('non-directory parent: '+key+' for '+n)
# Compare mode, file integrity and stock init symlink without executing it.
initref=j(112,'init-reference-review.json');target=initref['resolved_archive_path']
init=merged.get('init');resolved=merged.get(target)
init_ok=bool(init and stat.S_ISLNK(init['mode']) and init['data']==('/'+target).encode()
 and resolved and stat.S_ISREG(resolved['mode']) and resolved['mode']&0o111 and sha(resolved['data'])==initref['elf']['sha256']
 and origin['init']=='generic' and origin[target]=='generic')
if not init_ok:layout_blockers.append('stock init resolution/hash mismatch')
if new not in merged or not stat.S_ISDIR(merged[new]['mode']):layout_blockers.append('native module directory missing')
else:
 try:
  result=check_manifest(merged,new,records,release)
  if result!=(load,deps,soft):layout_blockers.append('native manifest changed in combined view')
  if any(origin[n]!='vendor' for n in merged if n==new or n.startswith(new+'/')):layout_blockers.append('native directory overlaid by generic')
 except ValueError as e:layout_blockers.append(str(e))
eligible=[n for n,e in sorted(merged.items()) if n.startswith('lib/modules/') and '/' not in n[len('lib/modules/'):] and stat.S_ISDIR(e['mode']) and version_pair(n.split('/')[-1])==version_pair(release)]
if eligible!=[new]:layout_blockers.append('matching module directory not unique')
save('overlay-collisions.json',{'model':'vendor then generic','collisions':collisions,'blockers':sorted(set(layout_blockers))})
# Inspect all visible stock/secondary .ko and manifests. Do not remove any stock files.
expected={new+'/'+x['file'] for x in records}
secondary=[];manifests=[]
for n,e in sorted(merged.items()):
 if pathlib.PurePosixPath(n).name.startswith('modules.load') and stat.S_ISREG(e['mode']):
  values=[x.strip() for x in e['data'].decode().splitlines() if x.strip() and not x.lstrip().startswith('#')]
  manifests.append({'path':n,'origin':origin[n],'entries':values,'count':len(values),'native_primary':n==new+'/modules.load'})
with tempfile.TemporaryDirectory(prefix='fb134-secondary-') as tmp:
 for i,(n,e) in enumerate(sorted(merged.items())):
  if not n.endswith(('.ko','.ko.gz','.ko.xz','.ko.zst')) or n in expected:continue
  v=None;detail='NOT_REGULAR'
  if stat.S_ISREG(e['mode']) and e['data']:
   p=pathlib.Path(tmp)/(str(i)+'-'+pathlib.PurePosixPath(n).name);p.write_bytes(e['data'])
   q=subprocess.run(['modinfo','-F','vermagic',str(p)],capture_output=True,text=True,timeout=20)
   if q.returncode==0 and q.stdout.split():v=q.stdout.split()[0];detail='MATCH' if v==release else 'MISMATCH'
   else:detail='UNRESOLVED'
  secondary.append({'path':n,'origin':origin[n],'release':v,'abi_release_check':detail,'sha256':sha(e['data'])})
rootlists=[x for x in manifests if x['path'] in ('lib/modules/modules.load','lib/modules/modules.load.recovery')]
nonempty=[x for x in manifests if not x['native_primary'] and x['count']]
# Search bounded text and symlink contents for explicit legacy paths in either stream.
legacy_refs=[]
for n,e in sorted(merged.items()):
 d=e['data']
 if (stat.S_ISLNK(e['mode']) or (stat.S_ISREG(e['mode']) and not n.endswith('.ko') and len(d)<=4*1024*1024 and b'\0' not in d)) and b'5.4-gki' in d:legacy_refs.append({'path':n,'origin':origin[n]})
save('secondary-module-review.json',{'modules':secondary,'manifests':manifests,'nonempty_nonprimary_manifests':nonempty,
 'root_manifests':rootlists,'legacy_path_references':legacy_refs,'qualification':'Vermagic alone is not full ABI verification. Nonprimary manifests and stock modules remain under review; no runtime behavior inferred.'})
# Preserve both original compressed streams; concatenation is for offline validation only.
layout_blockers=sorted(set(layout_blockers))
integration_blockers=list(layout_blockers)
if nonempty:integration_blockers.append('nonempty secondary module manifests require runtime/ABI review')
if any(x['abi_release_check']!='MATCH' for x in secondary):integration_blockers.append('secondary stock module ABI unverified/incompatible')
if legacy_refs:integration_blockers.append('legacy path references remain')
archive=None
if not layout_blockers:
 dest=stage/out.name;dest.mkdir();archive=dest/'combined-vendor-generic.NOT-FLASHABLE.cpio.gz';temp=archive.with_suffix('.tmp')
 try:
  with temp.open('wb') as f:f.write(vendor_raw);f.write(generic_raw)
  with gzip.open(temp,'rb') as f:
   if f.read(len(vendor_data))!=vendor_data or f.read(len(generic_data))!=generic_data or f.read(1):raise ValueError('combined gzip streams failed roundtrip')
  with temp.open('rb') as f:
   if sha(f.read(len(vendor_raw)))!=fb133['candidate_sha256'] or sha(f.read(len(generic_raw)))!=ref['ramdisk_sha256'] or f.read(1):raise ValueError('compressed streams changed')
  os.replace(temp,archive)
 finally:
  if temp.exists():temp.unlink()
summary={'kernel_release':release,'vendor_sha256':fb133['candidate_sha256'],'generic_sha256':ref['ramdisk_sha256'],
 'combined_candidate_path':str(archive) if archive else None,'combined_candidate_sha256':digest(archive) if archive else None,
 'generic_entries':len(generic),'vendor_entries':len(vendor),'combined_visible_entries':len(merged),'collisions':len(collisions),
 'layout_blockers':layout_blockers,'integration_blockers':integration_blockers,'stock_init_hash_match':init_ok,'native_modules':len(load),
 'matching_version_directories':eligible,'secondary_modules':len(secondary),'secondary_release_mismatches':sum(x['abi_release_check']=='MISMATCH' for x in secondary),
 'secondary_release_unresolved':sum(x['abi_release_check']=='UNRESOLVED' or x['abi_release_check']=='NOT_REGULAR' for x in secondary),
 'nonempty_secondary_manifests':len(nonempty),'legacy_path_references':len(legacy_refs),'combined_stream_roundtrip_pass':bool(archive),
 'static_layout_pass':not layout_blockers,'first_stage_boot_ready':False,'runtime_module_loading_verified':False,
 'android_init_integrated':False,'flash_ready':False,'stock_images_modified':False,'build_performed':False,'source_changes':0,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
save('integration-review.json',{'modeled_order':['vendor','generic'],'native_module_path':'/'+new,'stock_init_unchanged':init_ok,
 'blockers':integration_blockers+['boot image packaging and actual first-stage runtime unverified','UFS, display and FBE runtime unverified'],
 'qualification':'Offline concatenation preserves compressed input bytes and models file overlay. This is not boot.img/vendor_boot.img or a validated executable boot image.'})
(out/'status').write_text(('COMBINED LAYOUT STATIC PASS' if not layout_blockers else 'COMBINED LAYOUT BLOCKED')+'; FIRST STAGE RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB134: init={'PASS' if init_ok else 'FAIL'}; native={len(load)}; collisions={len(collisions)}; secondary={len(secondary)}; blockers={len(integration_blockers)}; layout={'PASS' if not layout_blockers else 'BLOCKED'}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
