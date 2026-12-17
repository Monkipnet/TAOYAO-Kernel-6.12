#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB137-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch137-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk'}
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
fb101,fb132,fb133,fb135,fb136=(j(101),j(132),j(133),j('135.1'),j(136))
release=fb136['kernel_release']
if any(x['kernel_release']!=release for x in (fb101,fb132,fb133,fb135)):raise ValueError('kernel release mismatch')
if not all(fb136[k] for k in ('static_recovery_order_pass','module_bytes_unchanged','stock_init_hash_match','primary_manifest_unchanged')) or not fb132['static_major_minor_filter_verified'] or not fb135['depmod_pass']:raise ValueError('previous stage incomplete')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
new='lib/modules/'+release
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release) or fb133['new_module_directory']!='/'+new:raise ValueError('release mismatch')
vp=pathlib.Path(fb133['candidate_path']);gp=pathlib.Path(fb136['generic_candidate_path']);cp=pathlib.Path(fb136['combined_candidate_path'])
for p,want in ((vp,fb133['candidate_sha256']),(gp,fb136['generic_candidate_sha256']),(cp,fb136['combined_candidate_sha256'])):
 if not p.is_file() or p.stat().st_size>MAX or digest(p)!=want:raise ValueError('candidate missing or changed: '+str(p))
if fb136['vendor_sha256']!=fb133['candidate_sha256']:raise ValueError('vendor reference differs')
vendor_raw=vp.read_bytes();generic_raw=gp.read_bytes()
with cp.open('rb') as f:
 if f.read(len(vendor_raw))!=vendor_raw or f.read(len(generic_raw))!=generic_raw or f.read(1):raise ValueError('combined stream layout changed')
def inflate(raw):
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('ramdisk too large')
 return d
vendor,_,_=parse(inflate(vendor_raw));generic,_,_=parse(inflate(generic_raw))
visible={**vendor,**generic}
primary=j(133,'module-order.json')
load,deps,soft=check_manifest(visible,new,primary,release)
plan=j(136,'recovery-order.json');review=j(136,'recovery-init-review.json');abi=j('135.1','audio-abi-review.json')
abi_by_name={x['module']:x for x in abi}
prereq=set(plan['primary_prerequisites'])
if prereq!=set(review['primary_prerequisites']) or len(prereq)!=fb136['primary_prerequisites']:raise ValueError('prerequisite baseline mismatch')
lookup={norm(n):n for n in load};rank={n:i for i,n in enumerate(load)}
if not prereq<=set(lookup):raise ValueError('missing primary prerequisites')
# Validate transitive primary prerequisite closure and manifest order.
closure={lookup[n] for n in prereq};todo=list(closure)
while todo:
 n=todo.pop()
 for d in deps[n]|{a for a,b in soft if b==n}:
  if d not in closure:closure.add(d);todo.append(d)
rows=[]
for n in load:
 if n not in closure:continue
 r=abi_by_name[norm(n)];e=visible[new+'/'+n]
 if sha(e['data'])!=r['sha256'] or r['vermagic'].split()[0]!=release:raise ValueError('prerequisite ABI mismatch: '+n)
 rows.append({'module':norm(n),'path':'/'+new+'/'+n,'load_index':rank[n]+1,'direct_audio_prerequisite':norm(n) in prereq,'sha256':r['sha256'],'hard_dependencies':sorted(deps[n])})
save('prerequisite-review.json',{'primary_module_count':len(load),'prerequisites':sorted(prereq),'transitive_closure_count':len(closure),'ordered_closure':rows,'static_order_pass':True,'runtime_loaded':False})
# Validate exact stock init identity and the previously observed manifest helper.
# Do not execute or patch init. A local helper is not proof of caller/runtime behavior.
initref=j(112,'init-reference-review.json');ip=initref['resolved_archive_path'];init=visible[ip]['data']
known='38429485d5212ec36624e8d12808c83544f3ce41fcad21f07f5f29075b1b6d9b'
if sha(init)!=known or initref['elf']['sha256']!=known or visible['init']['data']!=('/'+ip).encode():raise ValueError('stock init identity differs')
if len(init)<64 or init[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',init,18)[0]!=183:raise ValueError('unsupported init ELF')
phoff=struct.unpack_from('<Q',init,32)[0];entsize,num=struct.unpack_from('<HH',init,54)
if entsize<56 or num>1024 or phoff+entsize*num>len(init):raise ValueError('invalid program table')
segs=[]
for i in range(num):
 t,flags,off,va,pa,fs,ms,al=struct.unpack_from('<IIQQQQQQ',init,phoff+i*entsize)
 if t==1:
  if off+fs>len(init) or fs>ms:raise ValueError('invalid ELF segment')
  segs.append((off,va,fs,flags))
def readva(addr,n,code=False):
 matches=[x for x in segs if x[1]<=addr and addr+n<=x[1]+x[2] and (not code or x[3]&1)]
 if len(matches)!=1:raise ValueError('ambiguous ELF address')
 o,v,_,_=matches[0];return init[o+addr-v:o+addr-v+n]
# Anchors from FB131: default name, conditional recovery suffix, stat, conditional selection.
anchors={0x76190:0x90fffd14,0x76194:0x912ada94,0x7619c:0x36000760,0x76230:0x90fffd01,0x76234:0x9113b421,0x7623c:0x528002c2,0x76248:0x94020f8e,0x76264:0x94020fdf,0x7626c:0x90fffce9,0x76270:0x9110f929,0x76274:0x7100001f,0x76278:0x9a940134,0x76288:0xaa1403e0}
for addr,word in anchors.items():
 if struct.unpack('<I',readva(addr,4,True))[0]!=word:raise ValueError('stock manifest-selection anchor differs')
for addr,s in ((0x16ab6,b'modules.load\0'),(0x1243e,b'modules.load.recovery\0'),(0x164ed,b'/modules.load.recovery')):
 if readva(addr,len(s))!=s:raise ValueError('stock manifest-selection string differs')
normal=new+'/modules.load';recovery=new+'/modules.load.recovery';root_recovery='lib/modules/modules.load.recovery'
eligible=[n for n,e in sorted(visible.items()) if n.startswith('lib/modules/') and '/' not in n[len('lib/modules/'):] and stat.S_ISDIR(e['mode']) and version_pair(n.split('/')[-1])==version_pair(release)]
if eligible!=[new]:raise ValueError('matching version directory no longer unique')
if recovery in visible or root_recovery in visible:raise ValueError('unexpected recovery manifest requires explicit comparison')
save('manifest-selection-review.json',{'stock_init_sha256':known,'validated_helper_anchors':len(anchors),'default_manifest':'/'+normal,
 'recovery_manifest':'/'+recovery,'recovery_manifest_present':False,'modeled_selection_if_recovery_stat_fails':'/'+normal,
 'matching_version_directories':eligible,'primary_prerequisites_present':True,'static_helper_verified':True,
 'qualification':'Helper defaults to modules.load and conditionally switches on successful stat of modules.load.recovery. Actual caller, filesystem and runtime execution not proven.'})
# Recheck recovery action and candidate module files.
migration=j('135.1','integration-review.json');secondary={norm(p):p for p in migration['audio_paths']+migration['dependency_paths']}
rc=plan['changed_rc'];rcdata=generic[rc]['data']
if sha(rcdata)!=plan['patched_rc_sha256'] or rc!='init.recovery.qcom.rc':raise ValueError('recovery RC changed')
action=None;rc_rows=[]
for i,line in enumerate(rcdata.decode().splitlines(),1):
 s=line.strip()
 if re.match(r'^(on|service|import)(?:\s|$)',s):action=s if s.startswith('on ') else None
 m=re.match(r'^insmod\s+(/vendor/lib/modules/[A-Za-z0-9_.+\-]+\.ko)(?:\s|$)',s)
 if m and norm(m[1]) in secondary:
  n=norm(m[1]);p=secondary[n];e=visible.get(p)
  if action!='on early-init' or m[1]!='/'+p or not e or not stat.S_ISREG(e['mode']) or sha(e['data'])!=abi_by_name[n]['sha256']:raise ValueError('recovery command/path mismatch '+n)
  rc_rows.append({'module':n,'line':i,'trigger':action,'path':m[1]})
if [x['module'] for x in rc_rows]!=plan['ordered_modules'] or len(rc_rows)!=fb136['secondary_modules']:raise ValueError('recovery action order changed')
# A mounted vendor partition can hide ramdisk /vendor/lib/modules; inventory
# first-stage mount evidence without making or changing any mounts.
mounts=[];imports=[];boot_props=[]
for p,e in sorted(visible.items()):
 d=e['data']
 if not stat.S_ISREG(e['mode']) or len(d)>4*1024*1024 or b'\0' in d:continue
 name=pathlib.PurePosixPath(p).name
 if name.startswith('fstab.') or name in ('fstab','recovery.fstab'):
  for i,line in enumerate(d.decode(errors='replace').splitlines(),1):
   x=line.split('#',1)[0].split()
   if len(x)>=3 and x[1] in ('/vendor','/vendor_dlkm','/system','/system_root','/'):
    flags=x[4].split(',') if len(x)>4 else []
    mounts.append({'path':p,'line':i,'mountpoint':x[1],'first_stage_mount':'first_stage_mount' in flags})
 if p.endswith('.rc'):
  for i,line in enumerate(d.decode(errors='replace').splitlines(),1):
   s=line.strip()
   if s.startswith('import ') and 'init.recovery' in s:imports.append({'path':p,'line':i,'import':s})
 if name.endswith('.prop') or name=='prop.default':
  for i,line in enumerate(d.decode(errors='replace').splitlines(),1):
   if re.match(r'^ro\.(hardware|boot\.hardware|boot\.mode|boot\.force_normal_boot)=',line.strip()):
    boot_props.append({'path':p,'line':i,'property':line.strip()})
# Existing boot header command lines are only static hints; dynamic bootloader
# properties are not derived from them.
cmdline_hints=[]
boot_refs=[x for x in j(111,'stock-generic-ramdisk-review.json') if x.get('parsed') and x.get('ramdisk_sha256')]
vendor_refs=[x for x in j(107,'vendor-boot-discovery.json')['candidates'] if x.get('stock_dtb_match')]
for kind,refs in (('boot',boot_refs),('vendor_boot',vendor_refs)):
 if len(refs)!=1:continue
 p=pathlib.Path(refs[0]['path'])
 if not p.is_file():continue
 with p.open('rb') as f:h=f.read(4096)
 # Only known v3/v4 Android header locations.
 if kind=='boot' and h[:8]==b'ANDROID!' and len(h)>=1580 and struct.unpack_from('<I',h,40)[0] in (3,4):cmd=h[44:1580]
 elif kind=='vendor_boot' and h[:8]==b'VNDRBOOT' and len(h)>=2112 and struct.unpack_from('<I',h,8)[0] in (3,4):cmd=h[28:2076]
 else:continue
 for token in cmd.split(b'\0',1)[0].decode(errors='replace').split():
  if token.startswith(('androidboot.hardware=','androidboot.mode=','androidboot.force_normal_boot=')):cmdline_hints.append({'source':kind,'token':token})
vendor_mounts=[r for r in mounts if r['mountpoint']=='/vendor' and r['first_stage_mount']]
save('recovery-boot-sequence-review.json',{'stages':[{'stage':'native first-stage manifest','static_status':'PASS'},{'stage':'primary prerequisites loaded before recovery action','runtime_status':'UNVERIFIED'},{'stage':'recovery import and early-init action','static_command_order':'PASS','runtime_status':'UNVERIFIED'}],
 'recovery_commands':rc_rows,'primary_prerequisites':sorted(prereq),'recovery_imports':imports,'ramdisk_boot_properties':boot_props,'header_cmdline_hints':cmdline_hints,
 'fstab_mount_evidence':mounts,'vendor_first_stage_mount_entries':vendor_mounts,'vendor_ramdisk_path_visibility_verified':False,
 'qualification':'A first-stage /vendor mount may shadow generic ramdisk audio files. Recovery mode, actual mount behavior and bootloader properties are not established by this static inventory.'})
summary={'kernel_release':release,'vendor_candidate_path':str(vp),'vendor_candidate_sha256':digest(vp),'generic_candidate_path':str(gp),'generic_candidate_sha256':digest(gp),
 'combined_candidate_path':str(cp),'combined_candidate_sha256':digest(cp),'primary_modules':len(load),'recovery_modules':len(rc_rows),'direct_primary_prerequisites':len(prereq),
 'primary_prerequisite_closure':len(closure),'static_prerequisite_order_pass':True,'static_recovery_manifest_helper_pass':True,'recovery_manifest_present':False,
 'stock_init_hash_match':True,'static_recovery_command_order_pass':True,'vendor_first_stage_mount_entries':len(vendor_mounts),
 'vendor_path_runtime_verified':False,'recovery_trigger_runtime_verified':False,'primary_modules_runtime_loaded':False,'first_stage_runtime_verified':False,
 'flash_ready':False,'source_changes':0,'stock_images_modified':False,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STATIC PREREQUISITES AND RECOVERY MANIFEST HELPER PASS; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB137: primary={len(load)}; prerequisites={len(prereq)}; closure={len(closure)}; recovery={len(rc_rows)}; vendor mount evidence={len(vendor_mounts)}; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
