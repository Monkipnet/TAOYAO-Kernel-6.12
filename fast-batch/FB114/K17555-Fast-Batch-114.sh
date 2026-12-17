#!/usr/bin/env bash
# Read-only static validation. No modules are loaded and no images are modified.
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch114-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,struct,re,time,subprocess,collections
base,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',107:'ctJN6PH6',108:'qm6rfBxM',111:'JMVvekVA',112:'o9n2F8Bd',113:'moba0f90'}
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
def align(n,a=4):return (n+a-1)//a*a
MAX=128*1024*1024
def decompress(raw):
 if raw.startswith((b'070701',b'070702')): return raw
 if raw.startswith(b'\x1f\x8b'):
  with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:d=z.read(MAX+1)
  if len(d)>MAX: raise ValueError('ramdisk too large')
  return d
 raise ValueError('unsupported ramdisk format; expected gzip or newc')
def parse(data):
 pos=0; entries={}; trailers=0
 while pos<len(data):
  if data[pos:pos+6] not in (b'070701',b'070702'):
   if data[pos]==0:pos+=1;continue
   raise ValueError('invalid cpio signature')
  if pos+110>len(data):raise ValueError('truncated cpio')
  magic=data[pos:pos+6]; v=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)];pos+=110
  size,ns=v[6],v[11]
  if not 1<=ns<=4096 or pos+ns>len(data):raise ValueError('invalid cpio name')
  n=data[pos:pos+ns]
  if not n.endswith(b'\0'):raise ValueError('unterminated name')
  name=n[:-1].decode();pos=align(pos+ns)
  if pos+size>len(data):raise ValueError('truncated data')
  content=data[pos:pos+size];pos=align(pos+size)
  if magic==b'070702' and sum(content)&0xffffffff!=v[12]:raise ValueError('invalid cpio checksum')
  if name=='TRAILER!!!':trailers+=1;continue
  pp=pathlib.PurePosixPath(name)
  if pp.is_absolute() or '..' in pp.parts:raise ValueError('unsafe cpio path')
  name=str(pp)
  entries.setdefault(name,[]).append({'mode':v[1],'data':content})
  if len(entries)>100000:raise ValueError('too many cpio entries')
 if not trailers:raise ValueError('missing cpio trailer')
 return entries
def single(entries,name):
 x=entries.get(name,[])
 if len(x)!=1:raise ValueError('missing or duplicate entry '+name)
 return x[0]
build,full,v107,v111,v112,v113=(j(n) for n in (101,103,107,111,112,113))
release=v113['kernel_release']
if any(x['kernel_release']!=release for x in (full,v111,v112)):raise ValueError('kernel release mismatch')
if not v112['init_reference_valid_arm64'] or not v113['primary_modules_load_verified']:raise ValueError('previous stage incomplete')
if not full['depmod_pass']:raise ValueError('FB103 full-tree depmod failed')
candidate=pathlib.Path(v113['candidate_path'])
if not candidate.is_file() or digest(candidate)!=v113['candidate_sha256']:raise ValueError('FB113 candidate missing or changed')
B=pathlib.Path(__import__('os').environ.get('TAOYAO_BUILD','/root/k9355-uz4tr4pw/out'))
if (B/'.config').read_bytes()!=get(100,'config.after') or digest(B/'arch/arm64/boot/Image')!=build['image_sha256'] or digest(B/'Module.symvers')!=build['module_symvers_sha256']:raise ValueError('kernel build changed')
# Read the exact stock generic boot ramdisk from FB111, verify its hash and the
# resolved init file from FB112. Search strings only; hits do not prove execution.
refs=[x for x in j(111,'stock-generic-ramdisk-review.json') if x.get('parsed') and x.get('ramdisk_sha256')]
if len(refs)!=1:raise ValueError('stock generic boot selection ambiguous')
ref=refs[0]; boot=pathlib.Path(ref['path'])
with boot.open('rb') as f:
 h=f.read(4096)
 if len(h)<1580 or h[:8]!=b'ANDROID!':raise ValueError('unsupported boot image')
 k,rs=struct.unpack_from('<II',h,8);version=struct.unpack_from('<I',h,40)[0];offset=4096+align(k,4096)
 if version not in (3,4) or version!=ref['header_version'] or rs!=ref['ramdisk_bytes'] or rs>MAX or offset+rs>boot.stat().st_size:raise ValueError('boot range/version changed')
 f.seek(offset); compressed=f.read(rs)
if sha(compressed)!=ref['ramdisk_sha256']:raise ValueError('stock generic ramdisk changed')
generic=parse(decompress(compressed)); initreview=j(112,'init-reference-review.json'); ip=initreview['resolved_archive_path']; init=single(generic,ip)
if not stat.S_ISREG(init['mode']) or sha(init['data'])!=initreview['elf']['sha256']:raise ValueError('stock init changed')
# Report only module-path-related printable literals; a literal is not proof
# that init actually uses the path for a particular kernel or boot mode.
strings=set(m.group().decode('ascii') for m in re.finditer(rb'[\x20-\x7e]{4,512}',init['data']))
terms=('modules.load','modules.dep','/lib/modules','/vendor/lib/modules','uname','5.4-gki')
hits=sorted(s for s in strings if any(term in s for term in terms))
path_review={'init_path':ip,'init_sha256':sha(init['data']),'stock_primary_path':v113['replacement_path'],
 'secondary_path':'lib/modules','init_strings_related_to_modules':hits[:300],
 'strings_truncated':len(hits)>300,'runtime_search_path_confirmed':False,
 'explanation':'Strings alone do not prove control flow, kernel-release lookup, namespace, or first-stage loading.'}
save('init-module-path-review.json',path_review)
# Compare retained stock module with the native candidate, using bytes and
# modinfo identity plus the existing FB101 symbol CRC review.
vm=j(108,'stock-module-metadata.json')['msm_drm']; abi={x['module']:x for x in j(101,'native-module-abi.json')}
native=abi['msm_drm']; frags=j(107,'stock-fragment-inventory.json')
if len(frags)!=1:raise ValueError('unsupported vendor fragment count')
fragment=pathlib.Path(frags[0]['reference_path'])
if not fragment.is_file() or digest(fragment)!=frags[0]['sha256']:raise ValueError('stock vendor fragment changed')
stock=parse(decompress(fragment.read_bytes())); staged=parse(decompress(candidate.read_bytes()))
old=single(stock,vm['path']); retained=single(staged,vm['path'])
if not stat.S_ISREG(old['mode']) or sha(old['data'])!=vm['sha256'] or old['data']!=retained['data']:raise ValueError('secondary stock module changed')
lib=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
rel=pathlib.PurePosixPath(native['path'])
if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe native module path')
np=lib/rel
if not np.is_file() or digest(np)!=native['sha256']:raise ValueError('native module changed')
proc=subprocess.run(['modinfo','-F','vermagic',str(np)],capture_output=True,text=True)
if proc.returncode:raise ValueError('native modinfo failed: '+proc.stderr.strip())
if proc.stdout.strip()!=native['vermagic']:raise ValueError('native vermagic mismatch from FB101')
stock_release=vm['vermagic'].split()[0] if vm['vermagic'].split() else None
stock_release_matches=stock_release==release
native_vermagic_release=native['vermagic'].split()[0] if native['vermagic'].split() else None
native_static_ok=(native['arm64'] and not native['problems'] and not native['crc_mismatches'] and native['crc_checks']>0 and native_vermagic_release==release)
# Hard module dependencies only; hardware/firmware and DT bindings require separate evidence.
graph={}
for line in (lib/'modules.dep').read_text().splitlines():
 l,sep,r=line.partition(':')
 if sep:
  name=norm(l)
  if name in graph:raise ValueError('ambiguous full module tree')
  graph[name]=[norm(x) for x in r.split()]
if len(graph)!=full['module_total']:raise ValueError('full tree inventory changed')
builtin={norm(x) for x in (lib/'modules.builtin').read_text().splitlines() if x.strip()}
if 'msm_drm' not in graph:raise ValueError('native module missing from dependency graph')
closure=set();missing=set();visiting=set();cycles=set()
def visit(n):
 if n in builtin or n in closure:return
 if n in visiting:cycles.add(n);return
 if n not in graph:missing.add(n);return
 visiting.add(n)
 for d in graph[n]:visit(d)
 visiting.remove(n);closure.add(n)
visit('msm_drm')
first={x['module'] for x in j(108,'native-first-stage-inventory.json')}
secondary={'stock_path':vm['path'],'stock_sha256':vm['sha256'],'stock_vermagic':vm['vermagic'],
 'stock_release_matches_native_kernel':stock_release_matches,'stock_retained_in_FB113':True,
 'native_path':str(np),'native_sha256':native['sha256'],'native_vermagic':native['vermagic'],
 'native_crc_checks':native['crc_checks'],'native_crc_mismatches':native['crc_mismatches'],
 'native_static_abi_review_pass':native_static_ok,'native_direct_dependencies':graph['msm_drm'],
 'native_hard_closure':sorted(closure),'native_closure_missing_from_FB108':sorted(closure-first),
 'missing_graph_modules':sorted(missing),'dependency_cycles':sorted(cycles),
 'native_in_FB113': 'msm_drm' in first,'native_runtime_verified':False,
 'feature_or_device_tree_compatible_verified':False,'automatic_replacement_performed':False}
save('secondary-module-abi-review.json',secondary)
summary={'kernel_release':release,'stock_init_hash_match':True,'init_module_string_count':len(hits),
 'runtime_search_path_confirmed':False,'stock_msm_drm_release_matches':stock_release_matches,
 'native_msm_drm_static_abi_pass':native_static_ok,'native_hard_closure_count':len(closure),
 'native_closure_not_in_FB108_count':len(closure-first),'missing_graph_count':len(missing),'cycles_count':len(cycles),
 'android_init_integrated':False,'boot_compatibility_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC REVIEW COMPLETE; RUNTIME AND BOOT REVIEW REQUIRED; NOT FLASHABLE\n')
print(f'FB114: init path runtime=UNVERIFIED; stock release match={stock_release_matches}; native static ABI={native_static_ok}; native hard closure={len(closure)}; missing graph={len(missing)}')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
