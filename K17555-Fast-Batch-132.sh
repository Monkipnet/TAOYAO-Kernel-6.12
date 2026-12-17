#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch132-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,os,gzip,struct,io,stat
base,out=map(pathlib.Path,sys.argv[1:]);started=time.monotonic()
stems={111:'JMVvekVA',112:'o9n2F8Bd',121:'f6dBa1RD',128:'qmwZd5d6',129:'Cs94EgJz',130:'NYZZbeUl',131:'kTpnpW9U'}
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
def align(n,a=4):return (n+a-1)//a*a
last,fb121,fb112=j(128),j(121),j(112)
if len({x['kernel_release'] for x in (last,fb121,fb112)})!=1 or not fb112['init_reference_valid_arm64']:raise ValueError('previous stage invalid')
candidate=pathlib.Path(fb121['candidate_path'])
if not candidate.is_file() or digest(candidate)!=fb121['candidate_sha256']:raise ValueError('FB121 candidate changed')
refs=[x for x in j(111,'stock-generic-ramdisk-review.json') if x.get('parsed') and x.get('ramdisk_sha256')]
if len(refs)!=1:raise ValueError('stock generic boot selection ambiguous')
ref=refs[0];boot=pathlib.Path(ref['path']);MAX=128*1024*1024
with boot.open('rb') as f:
 h=f.read(4096)
 if len(h)<1580 or h[:8]!=b'ANDROID!':raise ValueError('unsupported Android boot header')
 kernel,rs=struct.unpack_from('<II',h,8);version=struct.unpack_from('<I',h,40)[0];offset=4096+align(kernel,4096)
 if version not in (3,4) or version!=ref['header_version'] or rs!=ref['ramdisk_bytes'] or not 0<rs<=MAX or offset+rs>boot.stat().st_size:raise ValueError('invalid boot ramdisk range')
 f.seek(offset);compressed=f.read(rs)
if sha(compressed)!=ref['ramdisk_sha256']:raise ValueError('stock ramdisk changed')
if compressed.startswith(b'\x1f\x8b'):
 with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as z:data=z.read(MAX+1)
elif compressed.startswith((b'070701',b'070702')):data=compressed
else:raise ValueError('unsupported ramdisk compression')
if len(data)>MAX:raise ValueError('expanded ramdisk too large')
initreview=j(112,'init-reference-review.json'); wanted=initreview['resolved_archive_path'];pos=0;matches=[];trailers=0
while pos<len(data):
 if data[pos:pos+6] not in (b'070701',b'070702'):
  if data[pos]==0:pos+=1;continue
  raise ValueError('invalid cpio signature')
 if pos+110>len(data):raise ValueError('truncated cpio')
 magic=data[pos:pos+6];v=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)];pos+=110
 size,ns=v[6],v[11]
 if not 1<=ns<=4096 or pos+ns>len(data):raise ValueError('invalid cpio name')
 raw=data[pos:pos+ns]
 if not raw.endswith(b'\0'):raise ValueError('unterminated name')
 name=raw[:-1].decode();pos=align(pos+ns)
 if pos+size>len(data):raise ValueError('truncated entry')
 content=data[pos:pos+size];pos=align(pos+size)
 if magic==b'070702' and sum(content)&0xffffffff!=v[12]:raise ValueError('invalid checksum')
 if name=='TRAILER!!!':trailers+=1;continue
 p=pathlib.PurePosixPath(name)
 if p.is_absolute() or '..' in p.parts:raise ValueError('unsafe cpio path')
 if str(p)==wanted:matches.append(content)
if not trailers or len(matches)!=1 or sha(matches[0])!=initreview['elf']['sha256']:raise ValueError('resolved stock init missing or changed')
init=matches[0]
import subprocess,shutil,tempfile
fb130=j(130);analysis=j(130,'init-module-loader-analysis.json')
if fb130['kernel_release']!=fb121['kernel_release'] or not fb130['stock_init_hash_match'] or sha(init)!=analysis['init_sha256']:raise ValueError('FB130 baseline differs')
if len(init)<64 or init[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',init,18)[0]!=183:raise ValueError('unsupported init ELF')
phoff=struct.unpack_from('<Q',init,32)[0]; phentsize,phnum=struct.unpack_from('<HH',init,54)
if phentsize<56 or phnum>1024 or phoff+phentsize*phnum>len(init):raise ValueError('invalid program headers')
segments=[]
for i in range(phnum):
 ptype,flags,off,va,pa,fs,ms,al=struct.unpack_from('<IIQQQQQQ',init,phoff+i*phentsize)
 if ptype==1:
  if off+fs>len(init) or fs>ms:raise ValueError('invalid load segment')
  segments.append({'index':i,'flags':flags,'offset':off,'vaddr':va,'file_bytes':fs})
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
# The FB131 stock binary is identified by its hash; fail closed on any other build.
fb131=j(131); control=j(131,'init-control-flow-review.json')
known='38429485d5212ec36624e8d12808c83544f3ce41fcad21f07f5f29075b1b6d9b'
if sha(init)!=known or control['init_sha256']!=known or not fb131['stock_init_hash_match'] or fb131['kernel_release']!=fb121['kernel_release']:
 raise ValueError('FB131 stock init identity mismatch')
def read_va(addr,n,executable=False):
 matches=[x for x in segments if x['vaddr']<=addr and addr+n<=x['vaddr']+x['file_bytes'] and (not executable or x['flags']&1)]
 if len(matches)!=1:raise ValueError('unmapped or ambiguous virtual address')
 x=matches[0];o=x['offset']+addr-x['vaddr'];return init[o:o+n]
def cstring(addr):
 value=bytearray()
 for i in range(128):
  b=read_va(addr+i,1)
  if b==b'\0':return value.decode('ascii')
  value.extend(b)
 raise ValueError('unterminated expected rodata string')
# Validate exact observed instructions against the recovered stock ELF, not merely
# the textual report. These anchors establish the directory filter, not runtime.
expected={
 0x763a8:0x9402115e, # uname
 0x763c0:0x91020a95, # utsname.release (offset 130)
 0x763c4:0xd0fffce1,0x763c8:0x912a7421, # format
 0x763cc:0x9101f3e2,0x763d0:0x9101e3e3,
 0x763dc:0x94021191,0x763e0:0x7100081f, # sscanf, two conversions
 0x763f8:0xd0fffcc0,0x763fc:0x91099000,0x76400:0x94020ff8,
 0x76414:0x94020ff7,0x76420:0xd0fffcf7,0x76424:0x912a76f7,
 0x76444:0x39404808,0x76448:0x7100111f,0x7644c:0x54ffff61, # DT_DIR
 0x76450:0x91004c18,0x76454:0x910203e2,0x76458:0x910123e3,
 0x76460:0xaa1703e1,0x7646c:0x9402116d,0x76470:0x7100081f,0x76474:0x54fffe21,
 0x76478:0x294fa3e9,0x7647c:0x6b09011f,0x76480:0x54fffdc1,
 0x76484:0xb9404be8,0x76488:0xb9407be9,0x7648c:0x6b09011f,0x76490:0x54fffd41,
 0x76530:0xeb1b035f,0x76534:0x54000cc0}
for addr,word in expected.items():
 if struct.unpack('<I',read_va(addr,4,True))[0]!=word:raise ValueError('FB131 code anchor mismatch')
fmt=cstring(0x14a9d);root=cstring(0x10264);prefix=cstring(0x179d8)
if root!='/lib/modules' or prefix!='/lib/modules/':raise ValueError('module root mismatch')
# Only model simple decimal major/minor sscanf formats, including trailing suffixes.
if fmt not in ('%d.%d','%u.%u','%d.%u','%u.%d'):
 save('directory-selection-review.json',{'format':fmt,'module_root':root,'static_filter_verified':False})
 raise ValueError('unmodeled release format; manual review required')
def version_pair(name):
 m=re.match(r'^([0-9]+)\.([0-9]+)',name)
 if not m:return None
 return tuple(map(int,m.groups()))
release=fb121['kernel_release']
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release):raise ValueError('unexpected native release')
pair=version_pair(release)
# Inventory only: no files extracted, no module loaded, no boot image written.
MAX=256*1024*1024
with gzip.open(candidate,'rb') as z:blob=z.read(MAX+1)
if len(blob)>MAX:raise ValueError('candidate exceeds inspection limit')
entries,_,_=parse(blob)
del blob
relative=root.lstrip('/')
if relative not in entries or not stat.S_ISDIR(entries[relative]['mode']):raise ValueError('module root not a directory')
records=j(121,'module-order.json')
if len(records)!=fb121['native_modules']:raise ValueError('native module inventory differs')
expected_names=[x['file'] for x in records]
if len(set(expected_names))!=len(expected_names) or any(pathlib.PurePosixPath(n).name!=n or not n.endswith('.ko') for n in expected_names):raise ValueError('invalid native module filenames')
def list_at(path):
 entry=entries.get(path+'/modules.load')
 if entry is None:return None
 if not stat.S_ISREG(entry['mode']):raise ValueError('modules.load is not regular')
 return [x.strip() for x in entry['data'].decode().splitlines() if x.strip() and not x.lstrip().startswith('#')]
def inventory(path):
 names=list_at(path)
 ko=[n[len(path)+1:] for n,v in entries.items() if n.startswith(path+'/') and '/' not in n[len(path)+1:] and n.endswith('.ko') and stat.S_ISREG(v['mode'])]
 matching=sum(1 for x in records if (path+'/'+x['file']) in entries and stat.S_ISREG(entries[path+'/'+x['file']]['mode']) and sha(entries[path+'/'+x['file']]['data'])==x['sha256'])
 return {'path':'/'+path,'manifest_present':names is not None,'manifest_entries':len(names or []),'native_hash_matches':matching,
         'module_files':len(ko),'manifest_exact_native_order':names==expected_names}
directories=[]
for n,e in sorted(entries.items()):
 if not n.startswith(relative+'/') or '/' in n[len(relative)+1:] or not stat.S_ISDIR(e['mode']):continue
 name=n[len(relative)+1:];v=version_pair(name)
 directories.append(dict(inventory(n),name=name,version_pair=v,eligible_under_static_filter=v==pair))
root_inventory=inventory(relative)
primary='lib/modules/5.4-gki'
primaries=[d for d in directories if d['path']=='/'+primary]
if len(primaries)!=1 or not primaries[0]['manifest_exact_native_order'] or primaries[0]['native_hash_matches']!=len(records):raise ValueError('FB121 primary manifest or module bytes differ')
eligible=[x for x in directories if x['eligible_under_static_filter']]
suggested=relative+'/'+release
review={'stock_init_sha256':known,'validated_instruction_anchors':len(expected),'release_format':fmt,
 'module_root':root,'kernel_release':release,'kernel_major_minor':pair,'static_filter_verified':True,
 'directories':directories,'eligible_directories':eligible,'root_fallback_inventory':root_inventory,
 'primary_eligible':primaries[0]['eligible_under_static_filter'],'proposed_native_directory':'/'+suggested,
 'proposed_directory_already_exists':suggested in entries,'proposed_name_eligible':version_pair(release)==pair,
 'qualification':'Static major/minor filter for actual directory entries only; later selection, fallback and runtime loading are not verified. Proposed name is not a boot guarantee.'}
save('directory-selection-review.json',review)
summary={'kernel_release':release,'stock_init_hash_match':True,'candidate_sha256_match':True,
 'static_major_minor_filter_verified':True,'observed_primary_eligible':review['primary_eligible'],
 'eligible_version_directories':len(eligible),'native_modules':len(records),'root_manifest_entries':root_inventory['manifest_entries'],
 'proposed_native_directory':review['proposed_native_directory'],'runtime_module_path_confirmed':False,
 'first_stage_path_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-started,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC DIRECTORY FILTER VERIFIED; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB132: release={release}; primary eligible={review['primary_eligible']}; matching dirs={len(eligible)}; root manifest={root_inventory['manifest_entries']}; modules={len(records)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
