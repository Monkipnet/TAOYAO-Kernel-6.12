#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB138-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch138-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs'}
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
fb101,fb133,fb135,fb136,fb137=(j(101),j(133),j('135.1'),j(136),j(137))
release=fb137['kernel_release']
if any(x['kernel_release']!=release for x in (fb101,fb133,fb135,fb136)):raise ValueError('kernel release mismatch')
if not all(fb137[k] for k in ('static_prerequisite_order_pass','static_recovery_manifest_helper_pass','static_recovery_command_order_pass','stock_init_hash_match')) or not fb135['depmod_pass']:raise ValueError('validated baseline missing')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
new='lib/modules/'+release;isolated='lib/modules/recovery-audio'
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release) or fb133['new_module_directory']!='/'+new or version_pair(isolated.split('/')[-1]) is not None:raise ValueError('invalid native release or isolation name')
vp=pathlib.Path(fb137['vendor_candidate_path']);gp=pathlib.Path(fb137['generic_candidate_path'])
if fb137['vendor_candidate_sha256']!=fb133['candidate_sha256'] or fb137['generic_candidate_sha256']!=fb136['generic_candidate_sha256']:raise ValueError('FB137 candidate baseline differs')
for p,want in ((vp,fb137['vendor_candidate_sha256']),(gp,fb137['generic_candidate_sha256'])):
 if not p.is_file() or p.stat().st_size>MAX or digest(p)!=want:raise ValueError('candidate missing or changed: '+str(p))
def inflate(p):
 with gzip.open(p,'rb') as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('ramdisk too large')
 return d
vendor,vo,vt=parse(inflate(vp));generic,go,gt=parse(inflate(gp));visible={**vendor,**generic}
primary=j(133,'module-order.json')
pload,pdeps,psoft=check_manifest(visible,new,primary,release)
plan=j(136,'recovery-order.json');migration=j('135.1','integration-review.json')
abi=j('135.1','audio-abi-review.json');abi_by_name={x['module']:x for x in abi}
ordered=plan['ordered_modules'];oldpaths={norm(p):p for p in migration['audio_paths']+migration['dependency_paths']}
if set(ordered)!=set(oldpaths) or len(ordered)!=len(oldpaths) or len(ordered)!=fb137['recovery_modules']:raise ValueError('recovery module inventory differs')
for d in ('lib','lib/modules'):
 if d not in vendor or not stat.S_ISDIR(vendor[d]['mode']) or not stat.S_ISDIR(visible[d]['mode']):raise ValueError('physical module parent missing')
if any(n==isolated or n.startswith(isolated+'/') for n in visible):raise ValueError('isolated directory already exists')
mapping={p:isolated+'/'+pathlib.PurePosixPath(p).name for p in oldpaths.values()}
if len(set(mapping.values()))!=len(mapping):raise ValueError('destination collision')
for n,p in oldpaths.items():
 e=generic.get(p);r=abi_by_name[n]
 if not p.startswith('vendor/lib/modules/') or p in vendor or not e or not stat.S_ISREG(e['mode']) or e['nlink']!=1 or sha(e['data'])!=r['sha256'] or r['vermagic'].split()[0]!=release:raise ValueError('secondary module mismatch: '+n)
 if len(e['data'])<64 or e['data'][:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',e['data'],18)[0]!=183:raise ValueError('secondary module not ARM64: '+n)
# Only replace literal path operands in already validated recovery insmod commands.
rc=plan['changed_rc'];orig=generic[rc]['data']
if rc!='init.recovery.qcom.rc' or rc in vendor or generic[rc]['nlink']!=1 or not stat.S_ISREG(generic[rc]['mode']) or sha(orig)!=plan['patched_rc_sha256']:raise ValueError('recovery RC changed')
pattern=re.compile(rb'^([ \t]+insmod[ \t]+)(/vendor/lib/modules/[A-Za-z0-9_.+\-]+\.ko)(?=[ \t\r\n]|$)')
new_lines=[];found=[];changes=[];action=None
for i,line in enumerate(orig.splitlines(keepends=True),1):
 s=line.strip()
 if re.match(rb'^(on|service|import)(?:\s|$)',s):action=s if s.startswith(b'on ') else None
 m=pattern.match(line)
 if m and m[2][1:].decode() in mapping:
  old=m[2][1:].decode();dest=mapping[old];n=norm(old)
  if action!=b'on early-init':raise ValueError('unexpected recovery trigger')
  line=line[:m.start(2)]+('/'+dest).encode()+line[m.end(2):]
  found.append(n);changes.append({'line':i,'module':n,'old_path':'/'+old,'new_path':'/'+dest})
 new_lines.append(line)
if found!=ordered:raise ValueError('recovery RC command inventory/order mismatch')
patched=b''.join(new_lines)
# Audit other text and symlink contents for exact referenced legacy paths.
refs=[]
for p,e in sorted(visible.items()):
 d=patched if p==rc else e['data']
 if p in mapping or p.endswith('.ko'):continue
 if stat.S_ISLNK(e['mode']) or (stat.S_ISREG(e['mode']) and len(d)<=4*1024*1024 and b'\0' not in d):
  hits=[x for x in mapping if ('/'+x).encode() in d]
  if hits:refs.append({'path':p,'modules':[norm(x) for x in hits]})
save('path-reference-review.json',{'changed_commands':changes,'remaining_exact_old_path_references':refs,'scope':'Bounded text and symlink inspection only.'})
if refs:raise ValueError('legacy module path references remain')
# Move records across archives with new unique inode numbers; preserve content,
# file permissions, uid, gid, timestamps and other newc metadata.
def fields(rec):return [int(rec[6+i*8:14+i*8],16) for i in range(13)]
def record(name,d,meta,magic=b'070701'):
 v=list(meta);raw=name if isinstance(name,bytes) else name.encode()+b'\0'
 v[6]=len(d);v[11]=len(raw);v[12]=sum(d)&0xffffffff if magic==b'070702' else 0
 if len(raw)>4096 or any(not 0<=x<=0xffffffff for x in v):raise ValueError('archive metadata overflow')
 h=magic+b''.join(f'{x:08x}'.encode() for x in v)+raw
 return h+b'\0'*((-len(h))%4)+d+b'\0'*((-len(d))%4)
ino=max(x['ino'] for x in vendor.values())+1
# New directory inherits the existing module parent's owner/group and ordinary directory mode.
parent=fields(vendor['lib/modules']['record'])
dirfields=[ino,stat.S_IFDIR|0o755,parent[2],parent[3],2,0,0,parent[7],parent[8],0,0,0,0]
added=[record(isolated,b'',dirfields)]
for i,n in enumerate(ordered,1):
 p=oldpaths[n];e=generic[p];v=fields(e['record']);v[0]=ino+i
 added.append(record(mapping[p],e['data'],v,e['record'][:6]))
oldrc=generic[rc]['record'];rcfields=fields(oldrc);rawname=oldrc[110:110+rcfields[11]]
patched_record=record(rawname,patched,rcfields,oldrc[:6])
vdata=b''.join(vendor[n]['record'] for n in vo)+b''.join(added)+vt
gdata=b''.join(patched_record if n==rc else generic[n]['record'] for n in go if n not in mapping)+gt
if len(vdata)+len(gdata)>MAX:raise ValueError('combined candidate exceeds limit')
va,vorder,_=parse(vdata);ga,gorder,_=parse(gdata);after={**va,**ga}
if vorder!=vo+[isolated]+[mapping[oldpaths[n]] for n in ordered] or gorder!=[n for n in go if n not in mapping]:raise ValueError('archive entry order differs')
if any(va[n]['record']!=vendor[n]['record'] for n in vo) or any(ga[n]['record']!=generic[n]['record'] for n in go if n not in mapping and n!=rc):raise ValueError('unrelated archive record changed')
for old,dest in mapping.items():
 a,b=generic[old],va[dest];fa,fb=fields(a['record']),fields(b['record'])
 if a['data']!=b['data'] or any(fa[i]!=fb[i] for i in range(13) if i not in (0,11,12)):raise ValueError('relocated module bytes or metadata differ')
 if old in after or dest in ga:raise ValueError('duplicate or shadowed recovery module')
if any(n==isolated or n.startswith(isolated+'/') for n in ga):raise ValueError('isolated directory overlaid by generic')
if check_manifest(after,new,primary,release)!=(pload,pdeps,psoft):raise ValueError('first-stage manifest changed')
eligible=[n for n,e in sorted(after.items()) if n.startswith('lib/modules/') and '/' not in n[len('lib/modules/'):] and stat.S_ISDIR(e['mode']) and version_pair(n.split('/')[-1])==version_pair(release)]
if eligible!=[new]:raise ValueError('first-stage candidate directory no longer unique')
if {p for p in after if p.endswith('.ko')}!={new+'/'+x['file'] for x in primary}|set(mapping.values()):raise ValueError('combined module inventory differs')
initref=j(112,'init-reference-review.json');ip=initref['resolved_archive_path']
if sha(after[ip]['data'])!=initref['elf']['sha256'] or ga['init']['record']!=generic['init']['record']:raise ValueError('stock init changed')
if ga[rc]['data']!=patched:raise ValueError('recovery RC roundtrip changed')
# Inventory mountpoints that could shadow the new directory, without modifying fstab,
# mounting anything, or making claims about runtime root-switch behavior.
mounts=[];policy_files=[];context_hints=[]
for p,e in sorted(after.items()):
 d=e['data'];name=pathlib.PurePosixPath(p).name
 if 'file_contexts' in name or name.endswith(('.cil','.sepolicy')) or name=='sepolicy':policy_files.append({'path':p,'sha256':sha(d)})
 if not stat.S_ISREG(e['mode']) or len(d)>8*1024*1024 or b'\0' in d:continue
 if name.startswith('fstab.') or name in ('fstab','recovery.fstab'):
  for i,line in enumerate(d.decode(errors='replace').splitlines(),1):
   x=line.split('#',1)[0].split()
   if len(x)<3 or not x[1].startswith('/'):continue
   mp=x[1].rstrip('/') or '/'
   if mp in ('/vendor','/vendor_dlkm','/') or ('/'+isolated).startswith(mp+'/') or mp=='/'+isolated:
    mounts.append({'path':p,'line':i,'mountpoint':mp,'first_stage_mount':len(x)>4 and 'first_stage_mount' in x[4].split(',')})
 if 'file_contexts' in name:
  for i,line in enumerate(d.decode(errors='replace').splitlines(),1):
   if '/lib/modules' in line and not line.lstrip().startswith('#'):context_hints.append({'path':p,'line':i,'rule':line.strip()})
nonroot_shadow=[x for x in mounts if x['mountpoint']!='/' and (('/'+isolated).startswith(x['mountpoint']+'/') or x['mountpoint']=='/'+isolated)]
save('mount-isolation-review.json',{'old_directory':'/vendor/lib/modules','new_directory':'/'+isolated,
 'manifest_eligible_directories':eligible,'matching_version_filter':False,'fstab_mount_evidence':mounts,'nonroot_mounts_shadowing_new_path':nonroot_shadow,
 'root_switch_runtime_verified':False,'recovery_path_runtime_verified':False,'qualification':'Relocation removes direct dependence on /vendor mounts in the archive namespace. Root transitions, other dynamic mounts and runtime accessibility remain unverified.'})
save('security-policy-review.json',{'policy_files_preserved':policy_files,'file_contexts_text_hints':context_hints,'policy_changes':0,'runtime_label_verified':False,
 'qualification':'No security policy changes; runtime SELinux labels and permitted module loading must be verified on device.'})
if nonroot_shadow:raise ValueError('fstab contains mountpoint shadowing isolated directory')
# Publish only independent non-flashable ramdisk archives and offline concatenation.
dest=stage/out.name;dest.mkdir()
varchive=dest/'vendor-ramdisk-isolated-recovery.NOT-FLASHABLE.cpio.gz';garchive=dest/'generic-ramdisk-isolated-recovery.NOT-FLASHABLE.cpio.gz';carchive=dest/'combined-isolated-recovery.NOT-FLASHABLE.cpio.gz'
for path,d in ((varchive,vdata),(garchive,gdata)):
 with path.open('wb') as f:
  with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write(d)
 with gzip.open(path,'rb') as z:
  if z.read(MAX+1)!=d:raise ValueError('stream roundtrip failed')
with carchive.open('wb') as f:
 for path in (varchive,garchive):
  with path.open('rb') as g:shutil.copyfileobj(g,f)
with gzip.open(carchive,'rb') as z:
 if z.read(len(vdata))!=vdata or z.read(len(gdata))!=gdata or z.read(1):raise ValueError('combined stream roundtrip failed')
summary={'kernel_release':release,'vendor_candidate_path':str(varchive),'vendor_candidate_sha256':digest(varchive),'generic_candidate_path':str(garchive),'generic_candidate_sha256':digest(garchive),'combined_candidate_path':str(carchive),'combined_candidate_sha256':digest(carchive),
 'primary_modules':len(primary),'recovery_modules':len(ordered),'relocated_recovery_modules':len(mapping),'updated_recovery_commands':len(changes),'isolated_directory':'/'+isolated,
 'primary_manifest_unchanged':True,'primary_directory_unique':True,'module_bytes_unchanged':True,'stock_init_hash_match':True,'unrelated_entries_preserved':True,'fstab_unchanged':True,'security_policy_unchanged':True,
 'static_vendor_mount_isolation_pass':True,'recovery_runtime_path_verified':False,'selinux_runtime_labels_verified':False,'root_switch_runtime_verified':False,
 'first_stage_runtime_verified':False,'flash_ready':False,'source_changes':0,'stock_images_modified':False,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);save('recovery-module-paths.json',[{'module':n,'path':'/'+mapping[oldpaths[n]],'sha256':abi_by_name[n]['sha256']} for n in ordered])
(out/'status').write_text('RECOVERY MODULE PATH ISOLATION STATIC PASS; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB138: primary={len(primary)}; isolated recovery={len(mapping)}; commands={len(changes)}; mount shadow entries={len(nonroot_shadow)}; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
