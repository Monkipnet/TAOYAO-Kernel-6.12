#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB147-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch147-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn',141:'OmpvajEo',142:'3ujQXxoY',143:'UAdLALoM',144:'G4teOC6P','145.2':'4ZmKnLGK',146:'4fdisAEr'}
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
def nodes(d):
 if len(d)<40:raise ValueError('truncated FDT')
 magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
 if magic!=0xd00dfeed or not 40<=total<=len(d) or off+sz>total or strings+ss>total:raise ValueError('invalid FDT header')
 pos=off;stack=[];outnodes={}
 while pos<off+sz:
  if pos+4>off+sz:raise ValueError('truncated FDT token')
  tok=struct.unpack_from('>I',d,pos)[0];pos+=4
  if tok==1:
   e=d.index(b'\0',pos,off+sz);stack.append(d[pos:e].decode());pos=(e+4)&~3
   name='/'.join(stack) or '/'
   if name in outnodes:raise ValueError('duplicate FDT node')
   outnodes[name]={}
  elif tok==2:
   if not stack:raise ValueError('unbalanced node')
   stack.pop()
  elif tok==3:
   if not stack or pos+8>off+sz:raise ValueError('invalid FDT prop')
   n,s=struct.unpack_from('>II',d,pos);pos+=8
   if s>=ss or pos+n>off+sz:raise ValueError('invalid FDT property range')
   e=d.index(b'\0',strings+s,strings+ss);k=d[strings+s:e].decode()
   outnodes['/'.join(stack) or '/'][k]=d[pos:pos+n];pos=(pos+n+3)&~3
  elif tok==4:continue
  elif tok==9:
   if stack:raise ValueError('unbalanced FDT')
   return outnodes
  else:raise ValueError('unknown FDT token')
 raise ValueError('missing FDT end')
def require(ok,msg):
 if not ok:raise ValueError(msg)
def readrange(p,o,n):
 require(0<=o and 0<=n<=256*1024*1024 and o+n<=p.stat().st_size,'segment outside image')
 with p.open('rb') as f:f.seek(o);d=f.read(n)
 require(len(d)==n,'truncated segment')
 return d
def u32(d,o):return struct.unpack_from('<I',d,o)[0]
def pad(n,p):return (n+p-1)//p*p
def footer(p):
 d=readrange(p,p.stat().st_size-64,64)
 if d[:4]!=b'AVBf':return {'present':False}
 _,a,b,orig,off,size,_=struct.unpack('>4sIIQQQ28s',d)
 require(orig<=off and off+size<=p.stat().st_size-64 and size>=256,'invalid AVB footer')
 require(readrange(p,off,4)==b'AVB0','invalid VBMeta header')
 return {'present':True,'version':[a,b],'original_image_bytes':orig,'vbmeta_offset':off,'vbmeta_bytes':size,'range_valid':True}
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
  entries[name]={'mode':v[1],'ino':v[0],'nlink':v[4],'dev':(v[7],v[8]),'data':content,'record':data[start:pos],'meta':v};order.append(name)
  if len(order)>100000:raise ValueError('too many cpio entries')
 if trailer is None or any(data[pos:]):raise ValueError('missing trailer or multiple cpio archives')
 return entries,order,trailer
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
a,b,c,d,e,f=(j(i) for i in (101,138,139,142,144,'145.2'))
require(len({x['kernel_release'] for x in (a,b,c,d,e,f)})==1,'release mismatch')
require(f['stock_vendor_boot_recovered'] and f['stock_vendor_boot_payload_hash_verified'] and f['stock_vendor_boot_avbtool_pass'],'FB145.2 verification incomplete')
require(e['native_overlay_selector_pass'] and e['candidate_vendor_boot_dtb_exact'],'FB144 DT baseline incomplete')
prev=j(146)
require(prev['verified_stock_avb_pass'] and prev['stock_ramdisk_changed_paths']==2 and prev['ramdisk_conflicts']==0 and not prev['stock_dtb_reference_equivalent'],'FB146 delta baseline differs')
release=a['kernel_release'];layout=j(139,'boot-packaging-preflight.json');rr=j('145.2','source-discovery.json')
matches=[x for x in rr['results'] if x.get('status')=='MATCH']
require(len(matches)==1,'ambiguous recovered vendor boot')
old=pathlib.Path(layout['vendor_boot']['stock_path']);new=pathlib.Path(f['recovered_path'])
require(digest(old)==d['stock_images_sha256'][str(old)] and digest(new)==matches[0]['sha256'],'stock source identity changed')
require(digest(build/'arch/arm64/boot/Image')==a['image_sha256'] and digest(build/'Module.symvers')==a['module_symvers_sha256'] and (build/'.config').read_bytes()==get(100,'config.after'),'kernel identity changed')
def components(p):
 h=readrange(p,0,2112);page=u32(h,12);n=u32(h,24);dt=u32(h,2100)
 require(h[:8]==b'VNDRBOOT' and u32(h,8)==3 and u32(h,2096)==2112 and page==4096,'invalid stock vendor header')
 require(0<n<=MAX and 0<dt<64*1024*1024,'invalid stock component size')
 ro=pad(2112,page);do=ro+pad(n,page)
 return h,readrange(p,ro,n),readrange(p,do,dt)
oh,ord,odt=components(old);nh,nrd,ndt=components(new)
geo=matches[0]['geometry']
require(sha(nh)==geo['header_sha256'] and sha(nrd)==geo['ramdisk_sha256'] and sha(ndt)==geo['dtb_sha256'],'verified stock geometry differs')
# Read-only recheck of the recovered original's AVB metadata/hash.
tool=shutil.which('avbtool') or shutil.which('avbtool.py') or os.environ.get('TAOYAO_AVBTOOL')
require(bool(tool),'avbtool missing; cannot recheck recovered stock')
argv=[tool] if os.access(tool,os.X_OK) else [sys.executable,tool]
run=subprocess.run(argv+['verify_image','--image',str(new)],capture_output=True,timeout=60)
save('stock-avb-recheck.json',{'returncode':run.returncode,'output':(run.stdout+run.stderr).decode(errors='replace')[-3000:],'stock_artifact_sha256':digest(new),'trusted_device_key_verified':False})
require(run.returncode==0,'recovered original AVB verification failed')
# Parse the original and former stock DT bundle per recorded index.
def bundle(data):
 rows=[];pos=0
 while pos<len(data):
  require(len(data)-pos>=40 and data[pos:pos+4]==b'\xd0\x0d\xfe\xed','unrecognized DTB bundle boundary')
  n=struct.unpack_from('>I',data,pos+4)[0]
  require(40<=n<=len(data)-pos,'invalid DTB blob extent')
  rows.append(data[pos:pos+n]);pos+=n
  require(len(rows)<=256,'oversized DTB inventory')
 return rows
ob,nb=bundle(odt),bundle(ndt)
require(len(ob)==len(nb)==layout['vendor_boot']['stock_dtb_blob_records'],'DTB bundle inventory changed')
stockbase=get(90,'stock-base.dtb');stockoverlay=get(90,'stock-overlay.dtbo')
historical=get(90,'stock-merged.dtb');native=get(97,'merged.NOT-FLASHABLE.dtb')
require(len(ob)>7 and sha(ob[7])==sha(stockbase) and sha(native)==c['native_dtb_sha256'],'historical DT baseline changed')
def delta(l,r):
 l,r=nodes(l),nodes(r);add=sorted(set(r)-set(l));remove=sorted(set(l)-set(r));changed=[]
 for p in sorted(set(l)&set(r)):
  keys=sorted(k for k in set(l[p])|set(r[p]) if l[p].get(k)!=r[p].get(k))
  if keys:changed.append({'node':p,'properties':keys})
 return {'added_nodes':add,'removed_nodes':remove,'changed_nodes':changed,'counts':{'added':len(add),'removed':len(remove),'changed':len(changed)}}
def eqdiff(x):return not any(x['counts'].values())
selected_delta=delta(ob[7],nb[7]);selected_equal=eqdiff(selected_delta)
rows=[{'index':i,'old_sha256':sha(o),'recovered_sha256':sha(n),'bytes_equal':o==n,'old_bytes':len(o),'recovered_bytes':len(n)} for i,(o,n) in enumerate(zip(ob,nb))]
# Only replay the authenticated stock overlay on the recovered stock base.
# Never apply stock overlays to an already merged native DTB.
dtbo=old.parent/'dtbo.img';inventory=j(140,'stock-dtbo-review.json')
require(digest(dtbo)==inventory['sha256'],'stock DTBO changed after FB144')
require(sha(stockoverlay)==inventory['entries'][22]['sha256'],'historical TAOYAO overlay changed')
fd=build/'scripts/dtc/fdtoverlay';fd=str(fd) if fd.is_file() and os.access(fd,os.X_OK) else shutil.which('fdtoverlay')
merged_delta=None;replay=None
if fd:
 with tempfile.TemporaryDirectory(prefix='fb147-dt-') as td:
  p=pathlib.Path(td);(p/'base.dtb').write_bytes(nb[7]);(p/'overlay.dtbo').write_bytes(stockoverlay)
  proc=subprocess.run([fd,'-i',str(p/'base.dtb'),'-o',str(p/'merged.dtb'),str(p/'overlay.dtbo')],capture_output=True,timeout=60)
  replay={'returncode':proc.returncode,'stderr':proc.stderr.decode(errors='replace')[-2000:]}
  if proc.returncode==0 and (p/'merged.dtb').is_file():
   recovered_merged=(p/'merged.dtb').read_bytes();replay['sha256']=sha(recovered_merged)
   merged_delta=delta(historical,recovered_merged)
# The previously detected difference is authorized for restoration only
# from the independently AVB-verified stock artifact. No arbitrary edits.
path='/firmware/android/fstab/vendor';prop='fsmgr_flags'
def only_fstab_change(d):
 return bool(d and d['counts']=={'added':0,'removed':0,'changed':1} and d['changed_nodes']==[{'node':path,'properties':[prop]}])
previous_dt=j(146,'stock-dtb-reintegration.json')
require(only_fstab_change(selected_delta) and only_fstab_change(merged_delta),'unexpected recovered DTB delta')
require(selected_delta==previous_dt['selected_base_delta'] and merged_delta==previous_dt['merged_delta'],'FB146 DTB delta changed')
value=nodes(nb[7])[path][prop]
require(value==nodes(recovered_merged)[path][prop],'stock overlay modifies recovered fstab flag')
require(value.endswith(b'\0') and b'\0' not in value[:-1] and 0<len(value)<=4096,'invalid verified stock property encoding')
text=value[:-1].decode('ascii')
native_base=get(97,'base.dtb');native_overlay=get(97,'overlay.dtbo')
prior_native=j(141,'overlay-applicability.json')
require(sha(native_overlay)==prior_native['native_overlay_sha256'] and sha(native)==prior_native['native_already_merged_sha256'],'native DT artifact baseline changed')
prior=nodes(native_base)[path][prop]
require(prior==nodes(native)[path][prop],'native overlay unexpectedly modifies fstab flag')
fdtput=build/'scripts/dtc/fdtput';fdtput=str(fdtput) if fdtput.is_file() and os.access(fdtput,os.X_OK) else shutil.which('fdtput')
require(bool(fd) and bool(fdtput),'fdtoverlay/fdtput unavailable; cannot safely restore verified stock property')
with tempfile.TemporaryDirectory(prefix='fb147-native-') as td:
 p=pathlib.Path(td)
 (p/'base.dtb').write_bytes(native_base);(p/'overlay.dtbo').write_bytes(native_overlay)
 proc=subprocess.run([fdtput,'-t','s',str(p/'base.dtb'),path,prop,text],capture_output=True,timeout=60)
 require(proc.returncode==0,'fdtput restoration failed: '+proc.stderr.decode(errors='replace')[-1000:])
 restored_base=(p/'base.dtb').read_bytes()
 proc=subprocess.run([fd,'-i',str(p/'base.dtb'),'-o',str(p/'merged.dtb'),str(p/'overlay.dtbo')],capture_output=True,timeout=60)
 require(proc.returncode==0 and (p/'merged.dtb').is_file(),'native overlay replay failed')
 restored_merged=(p/'merged.dtb').read_bytes()
base_delta=delta(native_base,restored_base);native_delta=delta(native,restored_merged)
require(nodes(restored_base)[path][prop]==value and nodes(restored_merged)[path][prop]==value,'restored property differs from verified stock')
require((only_fstab_change(base_delta) or eqdiff(base_delta)) and (only_fstab_change(native_delta) or eqdiff(native_delta)),'unexpected native DT property changes')
dt_ok=True
save('stock-dtb-restoration.json',{'stock_bundle':rows,'selected_index':7,'overlay_index':22,'selected_base_delta':selected_delta,'stock_overlay_replay':replay,'merged_delta':merged_delta,'restored_property_path':path,'restored_property_name':prop,'verified_stock_property_sha256':sha(value),'previous_native_property_sha256':sha(prior),'restored_native_property_sha256':sha(nodes(restored_merged)[path][prop]),'native_base_delta':base_delta,'native_merged_delta':native_delta,'native_base_sha256':sha(restored_base),'native_overlay_sha256':sha(native_overlay),'native_merged_sha256':sha(restored_merged),'exact_verified_stock_value_restored':True,'qualification':'Offline artifact only. No verification settings generated, no source modification or hardware validation.'})
native=restored_merged
# Three-way path inventory: old stock, AVB-verified stock, FB138 native vendor
# ramdisk. Retain prior native edits and restore original bytes only where the
# prior candidate did not edit the same path. Do not silently restore legacy modules.
def inflate(data):
 require(data[:2]==b'\x1f\x8b','unsupported ramdisk compression')
 with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:d=z.read(MAX+1)
 require(len(d)<=MAX,'inflated ramdisk exceeds bound')
 return d
def sem(e):
 if e is None:return None
 m=e['meta']
 # inode number and modification time may differ across repacks. For hard
 # linked regular files, also compare inode and device/link identity.
 return (m[1],m[2],m[3],m[4],m[7],m[8],m[9],m[10],m[0] if stat.S_ISREG(m[1]) and m[4]>1 else 0,e['data'])
def desc(e):
 if e is None:return None
 m=e['meta'];return {'mode':oct(m[1]),'uid':m[2],'gid':m[3],'nlink':m[4],'rdev':[m[9],m[10]],'bytes':len(e['data']),'sha256':sha(e['data'])}
ve=pathlib.Path(b['vendor_candidate_path']);ge=pathlib.Path(b['generic_candidate_path'])
require(digest(ve)==b['vendor_candidate_sha256'] and digest(ge)==b['generic_candidate_sha256'],'FB138 ramdisk identity changed')
oldent,oldorder,_=parse(inflate(ord));newent,neworder,_=parse(inflate(nrd));cand,order,trailer=parse(inflate(ve.read_bytes()));gen,_,_=parse(inflate(ge.read_bytes()))
result=dict(cand);changes=[];conflicts=[]
for p in sorted(set(oldent)|set(newent)):
 o,n,x=oldent.get(p),newent.get(p),cand.get(p)
 if sem(o)==sem(n):continue
 row={'path':p,'old':desc(o),'recovered':desc(n),'candidate':desc(x)}
 # Never automatically change a module, manifest, hard-link group or an
 # already-migrated path; those require a driver/ABI-specific review.
 hardlink=any(z is not None and stat.S_ISREG(z['mode']) and z['nlink']>1 for z in (o,n,x))
 module_related=p=='lib/modules' or p.startswith('lib/modules/') or p.startswith('vendor/lib/modules/')
 if hardlink or module_related or (p in gen and sem(gen[p])!=sem(n)):
  row['action']='CONFLICT_REVIEW'
 elif sem(x)==sem(n):row['action']='ALREADY_MATCHES_RECOVERED'
 elif sem(x)==sem(o):
  if n is None:result.pop(p,None);row['action']='REMOVE_PER_RECOVERED_STOCK'
  else:result[p]=n;row['action']='RESTORE_VERIFIED_STOCK_ENTRY'
 else:row['action']='CONFLICT_REVIEW'
 changes.append(row)
 if row['action']=='CONFLICT_REVIEW':conflicts.append(p)
# If no conflicts, validate every changed original path in the combined
# generic/vendor view. Keep the known native module load lists and payloads.
for p,row in ((x['path'],x) for x in changes):
 if row['action']!='CONFLICT_REVIEW' and sem({**result,**gen}.get(p))!=sem(newent.get(p)):
  conflicts.append(p)
expected_fstab={'first_stage_ramdisk/fstab.default','first_stage_ramdisk/fstab.emmc'}
prev_ramdisk=j(146,'stock-ramdisk-reintegration.json')
require({x['path'] for x in changes}==expected_fstab and changes==prev_ramdisk['changed_stock_paths'],'FB146 ramdisk delta changed')
require(all(x['action']=='RESTORE_VERIFIED_STOCK_ENTRY' for x in changes) and not conflicts,'verified stock fstab restoration conflicts')
save('stock-ramdisk-reintegration.json',{'old_entries':len(oldent),'recovered_entries':len(newent),'candidate_entries':len(cand),'changed_stock_paths':changes,'conflicts':sorted(set(conflicts)),'qualification':'Three-way path review; no automatic edits to module paths, hard-link groups or conflicting candidate files.'})
blockers=[]
if not dt_ok:blockers.append('Recovered selected stock DTB/overlay differs from historical reference; native DTB requires targeted review')
if conflicts:blockers.append('Recovered stock ramdisk overlaps prior integration changes')
if blockers:
 summary={'kernel_release':release,'verified_stock_avb_pass':True,'stock_dtb_reference_equivalent':dt_ok,'stock_ramdisk_changed_paths':len(changes),'ramdisk_conflicts':len(set(conflicts)),'vendor_boot_reintegrated':False,'candidate_avb_authenticated':False,'flash_ready':False,'build_performed':False,'device_writes':0,'blockers':blockers,'elapsed_seconds':round(time.monotonic()-start,1)}
 save('summary.json',summary);(out/'status').write_text('REINTEGRATION BLOCKED; REVIEW VERIFIED STOCK DELTAS; NOT FLASHABLE\n')
 print(f"FB147: stock AVB PASS; DT reference={dt_ok}; ramdisk changes={len(changes)}; conflicts={len(set(conflicts))}; reintegration BLOCKED")
 sys.exit(0)
# Reassemble CPIO with preserved records and verified replacement records.
# Keep original order, append only genuinely new entries in stock order.
neworder2=[p for p in order if p in result]+[p for p in neworder if p in result and p not in cand]
require(len(neworder2)==len(result) and len(set(neworder2))==len(result),'newc inventory error')
for p in result:
 for parent in pathlib.PurePosixPath(p).parents:
  if str(parent)=='.':continue
  if str(parent) in result:require(stat.S_ISDIR(result[str(parent)]['mode']),'non-directory CPIO parent')
raw=b''.join(result[p]['record'] for p in neworder2)+trailer
require(len(raw)<=MAX,'reintegrated CPIO too large')
newrd=gzip.compress(raw,compresslevel=6,mtime=0) if changes else ve.read_bytes()
reparsed,_,_=parse(inflate(newrd))
require(set(reparsed)==set(result) and all(sem(reparsed[p])==sem(result[p]) for p in result),'reintegrated CPIO roundtrip mismatch')
visible={**reparsed,**gen}
require(set(reparsed)==set(cand) and all(sem(reparsed[p])==sem(cand[p]) for p in cand if p not in expected_fstab),'unrelated vendor ramdisk entry changed')
for p in expected_fstab:
 require(p in visible and sem(visible[p])==sem(newent[p]),'effective fstab differs from verified stock')
save('fstab-restoration.json',{'paths':[{'path':p,'verified_stock_sha256':sha(newent[p]['data']),'effective_candidate_sha256':sha(visible[p]['data']),'exact_match':True} for p in sorted(expected_fstab)],'unrelated_entries_unchanged':True,'verification_policy_derived_only_from_verified_stock':True})
primary=j(133,'module-order.json')
load,_,_=check_manifest(visible,'lib/modules/'+release,primary,release)
recovery=j(138,'recovery-module-paths.json')
require(len(load)==b['primary_modules'] and len(recovery)==b['recovery_modules'],'native module inventory differs')
for r in recovery:
 p=r['path'].lstrip('/');require(p in visible and sha(visible[p]['data'])==r['sha256'],'recovery module identity differs')
# Verify the existing boot companion before creating a revised vendor_boot.
images={pathlib.Path(x['path']).name:x for x in d['images']}
boot=images['boot.NOT-FLASHABLE.img'];require(digest(pathlib.Path(boot['path']))==boot['sha256'],'FB142 boot identity changed')
h=bytearray(nh);struct.pack_into('<I',h,24,len(newrd));struct.pack_into('<I',h,2100,len(native))
def padded(x):return x+b'\0'*(pad(len(x),4096)-len(x))
payload=padded(bytes(h))+padded(newrd)+padded(native)
require(len(payload)<=new.stat().st_size,'candidate exceeds stock file length')
dest=stage/out.name;require(not dest.exists(),'destination exists')
tmp=pathlib.Path(tempfile.mkdtemp(prefix='.fb147-',dir=stage))
try:
 p=tmp/'vendor_boot.NOT-FLASHABLE.img';p.write_bytes(payload)
 rh,rrd,rdt=components(p)
 require(rh==bytes(h) and rrd==newrd and rdt==native and not footer(p)['present'],'output roundtrip mismatch')
 changed=[i for i,(x,y) in enumerate(zip(nh,rh)) if x!=y]
 require(set(changed)<=set(range(24,28))|set(range(2100,2104)),'unexpected stock header mutation')
 manifest={'path':str(dest/p.name),'sha256':digest(p),'bytes':p.stat().st_size,'generic_boot_companion':boot,'vendor_ramdisk_sha256':sha(newrd),'experimental_merged_dtb_sha256':sha(native),'stock_header_sha256':sha(nh),'changed_header_byte_offsets':changed,'avb_signed':False,'flash_ready':False}
 (tmp/'vendor-ramdisk.NOT-FLASHABLE.cpio.gz').write_bytes(newrd)
 (tmp/'taoyao-base.NOT-FLASHABLE.dtb').write_bytes(restored_base)
 (tmp/'taoyao-22.NOT-FLASHABLE.dtbo').write_bytes(native_overlay)
 (tmp/'taoyao-merged.NOT-FLASHABLE.dtb').write_bytes(native)
 manifest['restored_base_sha256']=sha(restored_base)
 manifest['native_overlay_sha256']=sha(native_overlay)
 manifest['verified_stock_fstab_property_sha256']=sha(value)
 manifest['source_tree_modified']=False
 (tmp/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 (tmp/'NOT-FLASHABLE.txt').write_text('Offline only. Images are not authenticated for the device. Do not boot or flash.\n')
 tmp.rename(dest)
except BaseException:
 shutil.rmtree(tmp,ignore_errors=True);raise
save('candidate-image.json',manifest)
summary={'kernel_release':release,'verified_stock_avb_pass':True,'stock_dtb_reference_equivalent':False,'known_stock_dtb_delta_restored':True,'stock_fstab_files_restored':2,'stock_ramdisk_changed_paths':len(changes),'ramdisk_conflicts':0,'vendor_boot_reintegrated':True,'primary_modules':len(load),'recovery_modules':len(recovery),'candidate_path':manifest['path'],'candidate_sha256':manifest['sha256'],'candidate_avb_authenticated':False,'flash_ready':False,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('VERIFIED STOCK FSTAB AND DTB RESTORATION PASS; CANDIDATE NOT FLASHABLE\n')
print(f"FB147: stock AVB PASS; ramdisk changes={len(changes)}; native modules={len(load)+len(recovery)}; vendor_boot={manifest['bytes']} bytes; NOT FLASHABLE")
print('IMAGE: '+manifest['path'])
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
