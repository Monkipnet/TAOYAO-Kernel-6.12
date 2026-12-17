#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch131-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,os,gzip,struct,io
base,out=map(pathlib.Path,sys.argv[1:]);started=time.monotonic()
stems={111:'JMVvekVA',112:'o9n2F8Bd',121:'f6dBa1RD',128:'qmwZd5d6',129:'Cs94EgJz',130:'NYZZbeUl'}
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
refs=[]
for o in analysis['string_occurrences']:
 for x in o['direct_adrp_add_references']:
  refs.append({'text':o['text'],'address':int(x['instruction_vaddr'],16),'target':x['target_vaddr']})
if len(refs)>10000:raise ValueError('too many references')
windows=[]
for ref in sorted(refs,key=lambda x:x['address']):
 segs=[s for s in segments if s['flags']&1 and s['vaddr']<=ref['address']<s['vaddr']+s['file_bytes']]
 if len(segs)!=1 or ref['address']%4:raise ValueError('reference outside unique executable segment')
 seg=segs[0];lo=max(seg['vaddr'],ref['address']-160)&~3;hi=min(seg['vaddr']+seg['file_bytes'],ref['address']+164)&~3
 if windows and windows[-1]['segment']==seg['index'] and lo<=windows[-1]['end']:
  windows[-1]['end']=max(hi,windows[-1]['end']);windows[-1]['references'].append(ref)
 else:windows.append({'segment':seg['index'],'start':lo,'end':hi,'references':[ref]})
def sign(v,bits):return v-(1<<bits) if v&(1<<(bits-1)) else v
def branch(word,pc):
 if word&0xfc000000==0x94000000:return ('BL',pc+(sign(word&0x3ffffff,26)<<2))
 if word&0xfc000000==0x14000000:return ('B',pc+(sign(word&0x3ffffff,26)<<2))
 if word&0xff000010==0x54000000:return ('B.cond',pc+(sign((word>>5)&0x7ffff,19)<<2))
 if word&0x7e000000==0x34000000:return ('CBZ/CBNZ',pc+(sign((word>>5)&0x7ffff,19)<<2))
 if word&0x7e000000==0x36000000:return ('TBZ/TBNZ',pc+(sign((word>>5)&0x3fff,14)<<2))
 if word&0xfffffc1f==0xd65f0000:return ('RET',None)
 if word&0xfffffc1f==0xd61f0000:return ('BR',None)
 if word&0xfffffc1f==0xd63f0000:return ('BLR',None)
 return None
segments_by_id={s['index']:s for s in segments};graphs=[]
for w in windows:
 seg=segments_by_id[w['segment']];records=[]
 for pc in range(w['start'],w['end'],4):
  off=seg['offset']+pc-seg['vaddr'];word=struct.unpack_from('<I',init,off)[0];hit=branch(word,pc)
  if hit:records.append({'address':hex(pc),'instruction':hit[0],'target':hex(hit[1]) if hit[1] is not None else None,
                         'target_in_window':hit[1] is not None and w['start']<=hit[1]<w['end']})
 graphs.append({'start':hex(w['start']),'end_exclusive':hex(w['end']),
                'references':[{'text':r['text'],'address':hex(r['address']),'target':r['target']} for r in w['references']],
                'branch_instructions':records})
# Optional objdump output is an aid; failure is reported and never treated as proof.
disassembler=shutil.which('llvm-objdump') or shutil.which('aarch64-linux-gnu-objdump');disassembly=[]
if disassembler:
 with tempfile.TemporaryDirectory(prefix='fb131-init-') as tmp:
  path=pathlib.Path(tmp)/'stock-init';path.write_bytes(init)
  for i,w in enumerate(windows):
   try:
    q=subprocess.run([disassembler,'-d','--start-address='+str(w['start']),'--stop-address='+str(w['end']),str(path)],capture_output=True,text=True,timeout=30)
    if len(q.stdout)>2*1024*1024:raise ValueError('disassembly output too large')
    (out/f'disassembly-{i:02d}.txt').write_text(q.stdout)
    disassembly.append({'window':i,'returncode':q.returncode,'stderr':q.stderr[-1000:]})
   except subprocess.TimeoutExpired:disassembly.append({'window':i,'status':'TIMEOUT'})
save('init-control-flow-review.json',{'init_sha256':sha(init),'windows':graphs,'disassembler':disassembler,'disassembly':disassembly,
 'first_stage_path_verified':False,'qualification':'Local instruction windows and direct branch decoding are incomplete; indirect branches, data flow, call targets and runtime paths remain unproven.'})
summary={'kernel_release':fb121['kernel_release'],'stock_init_hash_match':True,'candidate_sha256_match':True,'xref_count':len(refs),'windows':len(windows),
 'branches_detected':sum(len(x['branch_instructions']) for x in graphs),'disassembler_available':bool(disassembler),'disassembly':disassembly,
 'first_stage_path_verified':False,'interconnect_runtime_verified':False,'display_hardware_verified':False,'fbe_runtime_verified':False,
 'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-started,1)}
save('summary.json',summary);(out/'status').write_text('PARTIAL INIT CONTROL FLOW REVIEW; MODULE LOAD PATH UNVERIFIED; NOT FLASHABLE\n')
print(f"FB131: xrefs={len(refs)}; windows={len(windows)}; branches={summary['branches_detected']}; module path=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
