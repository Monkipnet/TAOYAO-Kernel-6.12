#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch130-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,os,gzip,struct,io
base,out=map(pathlib.Path,sys.argv[1:]);started=time.monotonic()
stems={111:'JMVvekVA',112:'o9n2F8Bd',121:'f6dBa1RD',128:'qmwZd5d6',129:'Cs94EgJz'}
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
# Read-only ELF64/AArch64 analysis; no binary is executed or modified.
if len(init)<64 or init[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',init,18)[0]!=183:raise ValueError('unsupported stock init ELF')
phoff=struct.unpack_from('<Q',init,32)[0]; phentsize,phnum=struct.unpack_from('<HH',init,54)
if phentsize<56 or phnum>1024 or phoff+phentsize*phnum>len(init):raise ValueError('invalid program headers')
segments=[]
for i in range(phnum):
 ptype,flags,off,va,pa,fs,ms,al=struct.unpack_from('<IIQQQQQQ',init,phoff+i*phentsize)
 if ptype==1:
  if off+fs>len(init) or fs>ms:raise ValueError('invalid load segment')
  segments.append({'index':i,'flags':flags,'offset':off,'vaddr':va,'file_bytes':fs})
if not segments:raise ValueError('no loadable ELF segments')
strings=(b'/lib/modules',b'/lib/modules/',b'modules.load',b'modules.load.recovery',b'/modules.dep',b'uname')
occ=[]
for seg in segments:
 data=init[seg['offset']:seg['offset']+seg['file_bytes']]
 for term in strings:
  start=0
  while True:
   idx=data.find(term,start)
   if idx<0:break
   end=idx+len(term)
   if (idx==0 or data[idx-1]==0) and (end==len(data) or data[end]==0):
    occ.append({'text':term.decode(),'file_offset':seg['offset']+idx,'vaddr':seg['vaddr']+idx,'segment':seg['index']})
   start=idx+1
if len(occ)>1000:raise ValueError('too many string occurrences')
addresses={x['vaddr'] for x in occ};xrefs=[]
for seg in segments:
 if not (seg['flags']&1):continue
 start=seg['offset'];size=seg['file_bytes'];virt=seg['vaddr']
 for i in range(0,size-7,4):
  w=struct.unpack_from('<I',init,start+i)[0];n=struct.unpack_from('<I',init,start+i+4)[0]
  # Only consecutive ADRP + ADD-immediate on the same register, no heuristic
  # register tracking or inferred branches. Other encodings are not covered.
  if w&0x9f000000!=0x90000000 or n&0xffc00000!=0x91000000:continue
  reg=w&31
  if reg==31 or (n&31)!=reg or ((n>>5)&31)!=reg:continue
  imm=((w>>29)&3)|(((w>>5)&0x7ffff)<<2)
  if imm&(1<<20):imm-=1<<21
  target=((virt+i)&~4095)+(imm<<12)+((n>>10)&0xfff)
  if target in addresses:xrefs.append({'instruction_vaddr':hex(virt+i),'target_vaddr':hex(target),'register':reg})
  if len(xrefs)>10000:raise ValueError('too many cross references')
for o in occ:
 o['vaddr']=hex(o['vaddr']);o['file_offset']=hex(o['file_offset']);o['direct_adrp_add_references']=[x for x in xrefs if x['target_vaddr']==o['vaddr']]
save('init-module-loader-analysis.json',{'boot_path':str(boot),'init_path':wanted,'init_sha256':sha(init),'elf_load_segments':segments,'string_occurrences':occ,
 'method':'Exact NUL-terminated strings and consecutive AArch64 ADRP/ADD pairs only.',
 'limitations':['Other addressing modes, indirect access and code paths are not analyzed','Finding a reference does not prove execution or directory selection','No control-flow or runtime verification']})
summary={'kernel_release':fb121['kernel_release'],'stock_ramdisk_hash_match':True,'stock_init_hash_match':True,'candidate_sha256_match':True,
 'exact_strings_found':len(occ),'direct_adrp_add_references':len(xrefs),'first_stage_path_verified':False,'runtime_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-started,1)}
save('summary.json',summary);(out/'status').write_text('STATIC INIT BINARY XREF REVIEW; MODULE LOAD PATH UNVERIFIED; NOT FLASHABLE\n')
print(f"FB130: init hash=PASS; exact strings={len(occ)}; direct ADRP/ADD references={len(xrefs)}; runtime path=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
