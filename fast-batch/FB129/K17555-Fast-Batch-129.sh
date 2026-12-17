#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch129-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,os,gzip,struct,io
base,out=map(pathlib.Path,sys.argv[1:]);started=time.monotonic()
stems={111:'JMVvekVA',112:'o9n2F8Bd',121:'f6dBa1RD',128:'qmwZd5d6'}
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
init=matches[0];strings=sorted(set(m.group().decode('ascii') for m in re.finditer(rb'[\x20-\x7e]{4,512}',init)))
terms=('modules.load','modules.dep','/lib/modules','/vendor/lib/modules','uname','first_stage')
hits=[x for x in strings if any(t in x for t in terms)]
save('stock-init-binary-review.json',{'boot_path':str(boot),'stock_ramdisk_sha256':sha(compressed),'init_path':wanted,'init_sha256':sha(init),
 'module_path_strings':hits[:300],'truncated':len(hits)>300,'runtime_path_verified':False,
 'note':'Strings do not establish control flow or which directory the stock binary selects.'})
# Bounded local discovery only; no internet access or source identity assumption.
explicit=os.environ.get('TAOYAO_INIT_SOURCE');roots=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO'),pathlib.Path('/root/android')]
candidates=[];scanned=0;limited=False;prune={'.git','out','node_modules','.repo','build','prebuilts','.cache','venv'}
for root in roots:
 if not root.is_dir() or root.is_symlink():continue
 for dp,dirs,files in os.walk(root,followlinks=False):
  depth=len(pathlib.Path(dp).relative_to(root).parts)
  dirs[:]=sorted(x for x in dirs if x not in prune and not (pathlib.Path(dp)/x).is_symlink()) if depth<7 else []
  scanned+=1
  if scanned>30000:limited=True;break
  chosen=[n for n in ('init.cpp','first_stage_init.cpp','first_stage_mount.cpp') if n in files and (pathlib.Path(dp)/n).is_file() and not (pathlib.Path(dp)/n).is_symlink()]
  if len(chosen)<2:continue
  rootdir=pathlib.Path(dp);code=[]
  for n in chosen:
   p=rootdir/n
   if p.stat().st_size>1048576:continue
   for i,line in enumerate(p.read_text(errors='replace').splitlines(),1):
    if re.search(r'modules\.load|/lib/modules|LoadKernelModules|Modprobe|uname\(|utsname',line):code.append({'file':n,'line':i,'text':line.strip()[:400]})
  candidates.append({'directory':str(rootdir),'files':[{'name':n,'sha256':digest(rootdir/n)} for n in chosen],
                     'module_loading_source_hits':code[:150],'hits_truncated':len(code)>150,'matches_stock_binary_verified':False})
  if len(candidates)>=30:limited=True;break
 if limited:break
save('init-source-candidates.json',{'roots':[str(x) for x in roots],'directories_scanned':scanned,'limited':limited,'candidates':candidates,
 'network_download_attempted':False,'note':'Source candidates are not proven to produce this stock binary.'})
summary={'kernel_release':fb121['kernel_release'],'stock_ramdisk_hash_match':True,'stock_init_hash_match':True,'candidate_sha256_match':True,
 'directories_scanned':scanned,'discovery_limited':limited,'init_source_candidates':len(candidates),'module_path_string_count':len(hits),
 'init_source_matches_stock_verified':False,'first_stage_path_verified':False,'interconnect_runtime_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-started,1)}
save('summary.json',summary);(out/'status').write_text('INIT SOURCE DISCOVERY; MODULE LOAD PATH UNVERIFIED; NOT FLASHABLE\n')
print(f"FB129: init hash=PASS; source candidates={len(candidates)}; directories={scanned}; module path=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
