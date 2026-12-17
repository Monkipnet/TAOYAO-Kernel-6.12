#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB113-NOT-FLASHABLE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch113-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections
base,stage,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={107:'K17555-fast-batch107-reports-ctJN6PH6',111:'K17555-fast-batch111-reports-JMVvekVA',112:'K17555-fast-batch112-reports-o9n2F8Bd'}
def get(b,n):
 s=stems[b]; p=base/s/n
 if p.is_file():
  if p.stat().st_size>24*1024*1024: raise ValueError('oversized report')
  return p.read_bytes()
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as t:
  m=t.getmember(s+'/'+n)
  if not m.isfile() or m.size>24*1024*1024: raise ValueError('bad report member')
  return t.extractfile(m).read()
def j(b,n='summary.json'): return json.loads(get(b,n))
def save(n,x): (out/n).write_text(json.dumps(x,indent=2)+'\n')
def sha(x): return hashlib.sha256(x).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for x in iter(lambda:f.read(1024*1024),b''): h.update(x)
 return h.hexdigest()
def align(n): return (n+3)&~3
MAX=128*1024*1024
# Preserve each original CPIO record including metadata; reject multiple archives,
# duplicate names and unsupported checksums rather than silently rewriting them.
def parse(data):
 pos=0; entries={}; order=[]; trailer=None
 while pos<len(data):
  if data[pos:pos+6] not in (b'070701',b'070702'):
   if data[pos]==0: pos+=1; continue
   raise ValueError('invalid cpio signature')
  start=pos
  if pos+110>len(data): raise ValueError('truncated header')
  magic=data[pos:pos+6]; v=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)];pos+=110
  size,ns=v[6],v[11]
  if not 1<=ns<=4096 or pos+ns>len(data): raise ValueError('invalid entry name')
  n=data[pos:pos+ns]
  if n[-1:]!=b'\0': raise ValueError('unterminated name')
  name=n[:-1].decode(); pos=align(pos+ns)
  if pos+size>len(data): raise ValueError('truncated entry')
  content=data[pos:pos+size];pos=align(pos+size)
  if magic==b'070702' and sum(content)&0xffffffff!=v[12]: raise ValueError('invalid cpio checksum')
  if name=='TRAILER!!!': trailer=data[start:pos]; break
  path=pathlib.PurePosixPath(name)
  if path.is_absolute() or '..' in path.parts: raise ValueError('unsafe path')
  name=str(path)
  if name in entries: raise ValueError('duplicate cpio name: '+name)
  entries[name]={'mode':v[1],'ino':v[0],'nlink':v[4],'dev':(v[7],v[8]),'data':content,'record':data[start:pos]}
  order.append(name)
  if len(order)>100000: raise ValueError('too many cpio entries')
 if trailer is None or any(data[pos:]): raise ValueError('missing trailer or multi-archive input')
 return entries,order,trailer
def entry(name,mode,content,ino):
 n=name.encode()+b'\0'; fields=[ino,mode,0,0,1,0,len(content),0,0,0,0,len(n),0]
 a=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n
 return a+b'\0'*((-len(a))%4)+content+b'\0'*((-len(content))%4)
full=j(107); payload=j(111); checked=j(112)
if not checked['init_reference_valid_arm64'] or not checked['stock_ramdisk_hash_match'] or not checked['module_payload_hash_match']: raise ValueError('FB112 baseline incomplete')
if payload['kernel_release']!=checked['kernel_release']: raise ValueError('kernel release mismatch')
frags=j(107,'stock-fragment-inventory.json')
if len(frags)!=1 or not frags[0]['parsed']: raise ValueError('unsupported vendor fragment layout')
frag=frags[0]; stockpath=pathlib.Path(frag['reference_path']); pp=pathlib.Path(payload['module_payload_path'])
if not stockpath.is_file() or digest(stockpath)!=frag['sha256']: raise ValueError('stock fragment changed')
if not pp.is_file() or digest(pp)!=payload['module_payload_sha256']: raise ValueError('FB111 payload changed')
raw=stockpath.read_bytes()
if raw.startswith(b'\x1f\x8b'):
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z: vendor=z.read(MAX+1)
elif raw.startswith((b'070701',b'070702')): vendor=raw
else: raise ValueError('unsupported stock compression; expected gzip or newc')
if len(vendor)>MAX: raise ValueError('vendor cpio too large')
a,order,trailer=parse(vendor); b,border,_=parse(pp.read_bytes())
modulelist=[x for x in frag['lists'] if x['path']=='lib/modules/5.4-gki/modules.load' and x['eligible_for_normal_boot_review']]
if len(modulelist)!=1: raise ValueError('primary stock manifest missing or ambiguous')
target='lib/modules/5.4-gki'; removals={n for n in a if n.startswith(target+'/')}
if target not in a or not stat.S_ISDIR(a[target]['mode']): raise ValueError('stock module folder missing')
if target+'/modules.load' not in a or sha(a[target+'/modules.load']['data'])!=modulelist[0]['sha256']: raise ValueError('stock manifest changed')
new={}
for n in border:
 if n in ('lib','lib/modules'): continue
 if not n.startswith('lib/modules/') or not stat.S_ISREG(b[n]['mode']): raise ValueError('unexpected module payload entry')
 dest=target+'/'+n[len('lib/modules/'):]
 if '/' in dest[len(target)+1:]: raise ValueError('nested module payload')
 new[dest]=b[n]['data']
mods=[n for n in new if n.endswith('.ko')]
if len(mods)!=payload['candidate_modules']: raise ValueError('module count mismatch')
load=new[target+'/modules.load'].decode().splitlines(); expected={pathlib.PurePosixPath(x).name for x in mods}
if len(load)!=len(expected) or set(load)!=expected: raise ValueError('module manifest mismatch')
positions={n:i for i,n in enumerate(load)}
for line in new[target+'/modules.dep'].decode().splitlines():
 n,sep,deps=line.partition(':')
 if not sep or n not in positions or any(d not in positions or positions[d]>=positions[n] for d in deps.split()): raise ValueError('bad module dependency')
# Hardlink groups spanning the replaced subtree cannot be preserved safely.
groups=collections.defaultdict(set)
for n,v in a.items():
 if stat.S_ISREG(v['mode']) and v['nlink']>1: groups[(v['dev'],v['ino'])].add(n)
if any(g & removals and g-removals for g in groups.values()): raise ValueError('hardlinks cross replacement boundary')
# New inode numbers are allocated above those present in the stock archive.
ino=max((x['ino'] for x in a.values()),default=0)+1
if ino+len(new)>=0xffffffff: raise ValueError('cpio inode overflow')
merged=b''.join(a[n]['record'] for n in order if n not in removals)
merged+=b''.join(entry(n,stat.S_IFREG|0o644,data,ino+i) for i,(n,data) in enumerate(sorted(new.items())))+trailer
c,_,_=parse(merged)
if set(c)!=(set(a)-removals)|set(new): raise ValueError('candidate entry mismatch')
if any(c[n]['record']!=a[n]['record'] for n in set(a)-removals): raise ValueError('stock metadata changed')
if any(c[n]['data']!=data for n,data in new.items()): raise ValueError('candidate payload mismatch')
candidate=stage/out.name; candidate.mkdir()
archive=candidate/'vendor-ramdisk-primary-replacement.NOT-FLASHABLE.cpio.gz'
with archive.open('wb') as f:
 with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z: z.write(merged)
with gzip.open(archive,'rb') as f: reloaded=f.read(MAX+1)
if reloaded!=merged: raise ValueError('gzip verification failed')
secondary=[{'path':x['path'],'modules':x['modules'],'retained_as_stock':True} for x in frag['lists'] if x['path']!=target+'/modules.load']
report={'kernel_release':payload['kernel_release'],'candidate_path':str(archive),'candidate_sha256':digest(archive),
 'native_modules':len(mods),'replaced_stock_entries':len(removals),'unchanged_stock_entries':len(a)-len(removals),
 'stock_non_target_entries_byte_identical':True,'primary_modules_load_verified':True,'gzip_roundtrip_pass':True,
 'replacement_path':target,'replacement_path_runtime_confirmed':False,'secondary_stock_load_lists':secondary,
 'legacy_review_remaining':payload['legacy_runtime_review_remaining'],'android_init_integrated':False,'boot_compatibility_verified':False,
 'root_mount_verified':False,'fbe_runtime_verified':False,'complete_vendor_boot_assembled':False,'flash_ready':False,
 'stock_images_modified':False,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',report)
save('integration-review.json',{'replacement_path':target,'replacement_path_rationale':'FB107 stock primary manifest directory; native boot selection not verified',
 'removed_stock_paths':sorted(removals),'secondary_stock_load_lists':secondary,'blockers':['native Android init module search path not verified','secondary stock modules and load list need ABI review','13 legacy features require review','target boot, runtime and FBE unverified']})
(out/'status').write_text('ISOLATED VENDOR RAMDISK CANDIDATE; INTEGRATION REVIEW REQUIRED; NOT FLASHABLE\n')
print(f'FB113: vendor CPIO candidate PASS; modules={len(mods)}; stock secondary lists={len(secondary)}; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
