#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB136-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch136-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',112:'o9n2F8Bd',133:'4AiAZSE1','135.1':'5vme7Hyk'}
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
fb101,fb103,fb133,fb135=(j(101),j(103),j(133),j('135.1'))
release=fb135['kernel_release']
if any(x['kernel_release']!=release for x in (fb101,fb103,fb133)):raise ValueError('kernel release mismatch')
if not all(fb135[k] for k in ('audio_targets_abi_pass','depmod_pass','primary_manifest_unchanged','stock_init_hash_match','unrelated_generic_entries_preserved')):raise ValueError('FB135.1 baseline invalid')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('kernel build baseline changed')
new='lib/modules/'+release
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+\-]*',release) or fb133['new_module_directory']!='/'+new:raise ValueError('invalid native release')
vp=pathlib.Path(fb133['candidate_path']);gp=pathlib.Path(fb135['generic_candidate_path'])
for p,want in ((vp,fb133['candidate_sha256']),(gp,fb135['generic_candidate_sha256'])):
 if not p.is_file() or p.stat().st_size>MAX or digest(p)!=want:raise ValueError('candidate missing or changed: '+str(p))
if fb135['vendor_sha256']!=fb133['candidate_sha256']:raise ValueError('vendor reference differs')
vendor_raw=vp.read_bytes();generic_raw=gp.read_bytes()
def inflate(raw):
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('ramdisk too large')
 return d
vendor_data=inflate(vendor_raw);generic_data=inflate(generic_raw)
vendor,_,_=parse(vendor_data);generic,go,trailer=parse(generic_data)
primary=j(133,'module-order.json')
primary_load,primary_deps,primary_soft=check_manifest(vendor,new,primary,release)
plan=j('135.1','audio-closure-plan.json');migration=j('135.1','integration-review.json')
abi=j('135.1','audio-abi-review.json');abi_by_name={x['module']:x for x in abi}
targets=set(plan['stock_targets']);ordered=plan['secondary_order']
paths={norm(p):p for p in migration['audio_paths']+migration['dependency_paths']}
primary_names={norm(x['file']):x for x in primary}
if len(ordered)!=len(set(ordered)) or set(ordered)!=set(paths) or set(primary_names)&set(paths) or set(abi_by_name)!=set(paths)|set(primary_names):raise ValueError('FB135.1 module plan mismatch')
if len(targets)!=fb135['native_audio_replacements'] or len(ordered)-len(targets)!=fb135['additional_audio_dependencies'] or len(abi)!=fb135['total_visible_modules']:raise ValueError('FB135.1 count mismatch')
for n,p in paths.items():
 e=generic.get(p);r=abi_by_name[n]
 if not p.startswith('vendor/lib/modules/') or pathlib.PurePosixPath(p).parent.as_posix()!='vendor/lib/modules' or not e or not stat.S_ISREG(e['mode']) or sha(e['data'])!=r['sha256'] or r['vermagic'].split()[0]!=release:raise ValueError('secondary module mismatch: '+n)
for n,x in primary_names.items():
 if x['sha256']!=abi_by_name[n]['sha256']:raise ValueError('primary ABI baseline changed')
# Recheck dependencies against the original complete native module tree.
full=pathlib.Path(fb103['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
graph={}
for line in (full/'modules.dep').read_text().splitlines():
 left,sep,right=line.partition(':')
 if not sep or norm(left.strip()) in graph:raise ValueError('invalid dependency graph')
 graph[norm(left.strip())]={norm(x) for x in right.split()}
if len(graph)!=fb103['module_total']:raise ValueError('dependency graph inventory changed')
global_order=[norm(p) for p in primary_load]+ordered;rank={n:i for i,n in enumerate(global_order)}
prereq=set();edges=set()
for n in global_order:
 if n not in graph:raise ValueError('dependency provider missing '+n)
 for d in graph[n]:
  if d not in rank or rank[d]>=rank[n]:raise ValueError('hard dependency missing/out of order: '+n+' <- '+d)
  edges.add((d,n))
  if n in paths and d in primary_names:prereq.add(d)
builtin={norm(x) for x in (full/'modules.builtin').read_text().splitlines() if x.strip()}
if (full/'modules.softdep').is_file():
 for line in (full/'modules.softdep').read_text().splitlines():
  x=line.split()
  if not x or x[0].startswith('#'):continue
  if len(x)<2 or x[0]!='softdep':raise ValueError('invalid softdep declaration')
  n=norm(x[1])
  if n not in rank:continue
  direction=None
  for d in x[2:]:
   if d in ('pre:','post:'):direction=d;continue
   d=norm(d)
   if d in builtin and d not in rank:continue
   if direction is None or d not in rank:raise ValueError('unresolved soft dependency')
   a,b=(d,n) if direction=='pre:' else (n,d)
   if rank[a]>=rank[b]:raise ValueError('soft dependency out of order')
   edges.add((a,b))
   if b in paths and a in primary_names:prereq.add(a)
# Modify only exact stock recovery insmod commands; do not inject into normal boot
# or change import, mount, SELinux, AVB, encryption, or other existing commands.
rc='init.recovery.qcom.rc';e=generic.get(rc)
if not e or not stat.S_ISREG(e['mode']) or e['nlink']!=1:raise ValueError('stock recovery RC missing or hardlinked')
text=e['data'].decode('utf-8')
if '\0' in text or len(text)>1024*1024:raise ValueError('invalid recovery RC')
lines=text.splitlines(keepends=True)
# Match only literal insmod paths; retain original flags/arguments exactly.
pattern=re.compile(r'^([ \t]+)insmod[ \t]+(/vendor/lib/modules/[A-Za-z0-9_.+\-]+\.ko)(?:[ \t]+[^\r\n]*)?[ \t]*(?:\r?\n)?$')
stock_hits=[];action=None;actions={};other_hits=[];imports=[];mounts=[]
for i,line in enumerate(lines):
 stripped=line.strip()
 if re.match(r'^(on|service|import)(?:\s|$)',stripped):
  action=(i,stripped) if stripped.startswith('on ') else None
 if not stripped or stripped.startswith('#'):continue
 m=pattern.fullmatch(line)
 if m:
  n=norm(m[2])
  if n in paths:
   if n not in targets or m[2]!='/'+paths[n] or not action or line.rstrip('\r\n').rstrip().endswith('\\'):raise ValueError('unexpected recovery module load: '+n)
   stock_hits.append((i,n,m[1],action))
 elif re.match(r'^insmod\s',stripped) and any(n+'.ko' in stripped for n in targets):raise ValueError('unsupported recovery insmod syntax')
 if action and re.match(r'^(mount|mount_all|umount|umount_all|swapon_all)\s',stripped):mounts.append({'line':i+1,'action_line':action[0]+1,'command':stripped.split()[0]})
# Audit other RC files for explicit duplicate load commands/imports, without modifying them.
for p,v in sorted({**vendor,**generic}.items()):
 if not p.endswith('.rc') or not stat.S_ISREG(v['mode']) or len(v['data'])>4*1024*1024:continue
 for i,line in enumerate(v['data'].decode(errors='replace').splitlines(),1):
  s=line.strip()
  if s.startswith('#'):continue
  if s.startswith('import ') and 'init.recovery' in s:imports.append({'path':p,'line':i,'import':s})
  if p!=rc and re.match(r'^(insmod|modprobe)\s',s):
   hits=sorted(n for n,modpath in paths.items() if pathlib.PurePosixPath(modpath).name in s)
   if hits:other_hits.append({'path':p,'line':i,'modules':hits})
expected=[n for n in ordered if n in targets]
found=[n for _,n,_,_ in stock_hits]
save('recovery-init-review.json',{'path':rc,'original_sha256':sha(e['data']),'original_audio_commands':[{'line':i+1,'module':n,'action_line':a[0]+1,'trigger':a[1]} for i,n,_,a in stock_hits],
 'expected_original_order':expected,'other_rc_load_references':other_hits,'recovery_import_references':imports,'mount_commands_in_recovery_rc':mounts,'primary_prerequisites':sorted(prereq),
 'qualification':'Static archive references only; actual trigger, runtime mount visibility and primary prerequisites remain unverified.'})
if found!=expected or len(stock_hits)!=len(targets) or len({a for _,_,_,a in stock_hits})!=1:raise ValueError('stock recovery load order/action does not match safe insertion plan')
if other_hits:raise ValueError('other RC loading references require review')
# Insert dependencies immediately before the next original audio command in the validated
# order. Original commands and comments remain byte-for-byte, and are not moved.
insert={};pos=0;added=[]
for i,n,indent,_ in stock_hits:
 pending=[]
 while pos<len(ordered) and ordered[pos]!=n:
  dep=ordered[pos]
  if dep in targets:raise ValueError('original order incompatible with plan')
  pending.append(dep);pos+=1
 if pos==len(ordered):raise ValueError('stock target not in plan')
 pos+=1
 newline='\r\n' if lines[i].endswith('\r\n') else '\n'
 insert[i]=[indent+'insmod /'+paths[d]+newline for d in pending]
 added.extend(pending)
if pos!=len(ordered):raise ValueError('post-target dependencies need explicit action placement review')
if set(added)!=set(paths)-targets or len(added)!=len(set(added)):raise ValueError('dependency insertion incomplete')
patched=''.join(''.join(insert.get(i,[]))+line for i,line in enumerate(lines)).encode()
final_order=[]
for line in patched.decode().splitlines(keepends=True):
 m=pattern.fullmatch(line)
 if m and norm(m[2]) in paths:final_order.append(norm(m[2]))
if final_order!=ordered:raise ValueError('patched recovery load order differs')
# Preserve all original RC bytes except insertion and record length/checksum.
rec=e['record'];fields=[int(rec[6+i*8:14+i*8],16) for i in range(13)]
rawname=rec[110:110+fields[11]];fields[6]=len(patched);fields[12]=sum(patched)&0xffffffff if rec[:6]==b'070702' else 0
h=rec[:6]+b''.join(f'{v:08x}'.encode() for v in fields)+rawname
patched_record=h+b'\0'*((-len(h))%4)+patched+b'\0'*((-len(patched))%4)
newdata=b''.join(patched_record if n==rc else generic[n]['record'] for n in go)+trailer
if len(newdata)+len(vendor_data)>MAX:raise ValueError('candidate exceeds limit')
after,after_order,_=parse(newdata)
if after_order!=go or any(after[n]['record']!=generic[n]['record'] for n in go if n!=rc) or after[rc]['data']!=patched:raise ValueError('unrelated archive record changed')
initref=j(112,'init-reference-review.json');ip=initref['resolved_archive_path']
if sha(after[ip]['data'])!=initref['elf']['sha256'] or after['init']['record']!=generic['init']['record']:raise ValueError('stock init changed')
if check_manifest({**vendor,**after},new,primary,release)!=(primary_load,primary_deps,primary_soft):raise ValueError('primary manifest changed')
# Only produce isolated, explicitly non-flashable ramdisks.
dest=stage/out.name;dest.mkdir()
garchive=dest/'generic-ramdisk-recovery-audio.NOT-FLASHABLE.cpio.gz'
carchive=dest/'combined-recovery-audio.NOT-FLASHABLE.cpio.gz'
with garchive.open('wb') as f:
 with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write(newdata)
with gzip.open(garchive,'rb') as z:
 if z.read(MAX+1)!=newdata:raise ValueError('generic gzip roundtrip failed')
with carchive.open('wb') as f:
 f.write(vendor_raw)
 with garchive.open('rb') as g:shutil.copyfileobj(g,f)
with gzip.open(carchive,'rb') as z:
 if z.read(len(vendor_data))!=vendor_data or z.read(len(newdata))!=newdata or z.read(1):raise ValueError('combined gzip roundtrip failed')
save('recovery-order.json',{'original_order':found,'ordered_modules':final_order,'added_dependencies':added,'primary_prerequisites':sorted(prereq),
 'validated_dependency_edges':len(edges),'changed_rc':rc,'original_rc_sha256':sha(e['data']),'patched_rc_sha256':sha(patched),
 'runtime_order_verified':False,'qualification':'Order validated under the assumption that listed first-stage prerequisites are already loaded; recovery path visibility and trigger execution unverified.'})
summary={'kernel_release':release,'generic_candidate_path':str(garchive),'generic_candidate_sha256':digest(garchive),'combined_candidate_path':str(carchive),'combined_candidate_sha256':digest(carchive),
 'vendor_sha256':sha(vendor_raw),'primary_modules':len(primary),'secondary_modules':len(ordered),'added_recovery_insmod_commands':len(added),'existing_audio_commands_preserved':len(found),
 'changed_rc_files':1,'primary_prerequisites':len(prereq),'static_recovery_order_pass':True,'module_bytes_unchanged':True,'stock_init_hash_match':True,
 'primary_manifest_unchanged':True,'normal_boot_configuration_unchanged':True,'recovery_import_runtime_verified':False,'recovery_module_path_runtime_verified':False,
 'recovery_audio_runtime_verified':False,'first_stage_runtime_verified':False,'flash_ready':False,'source_changes':0,'stock_images_modified':False,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('RECOVERY AUDIO STATIC ORDER PASS; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB136: primary={len(primary)}; recovery={len(ordered)}; inserted={len(added)}; first-stage prerequisites={len(prereq)}; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
