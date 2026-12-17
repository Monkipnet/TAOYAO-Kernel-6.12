#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB139-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch139-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr'}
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
fb101,fb133,fb138,fb116=(j(101),j(133),j(138),j(116))
release=fb138['kernel_release']
if any(x['kernel_release']!=release for x in (fb101,fb133,fb116)):raise ValueError('release mismatch')
if not all(fb138[k] for k in ('static_vendor_mount_isolation_pass','primary_manifest_unchanged','module_bytes_unchanged','stock_init_hash_match','security_policy_unchanged','fstab_unchanged')):raise ValueError('FB138 baseline invalid')
image=build/'arch/arm64/boot/Image'
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(image)!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
with image.open('rb') as f:ih=f.read(64)
if len(ih)<64 or ih[56:60]!=b'ARM\x64':raise ValueError('compiled Image lacks ARM64 header magic')
vp=pathlib.Path(fb138['vendor_candidate_path']);gp=pathlib.Path(fb138['generic_candidate_path']);cp=pathlib.Path(fb138['combined_candidate_path'])
for p,want in ((vp,fb138['vendor_candidate_sha256']),(gp,fb138['generic_candidate_sha256']),(cp,fb138['combined_candidate_sha256'])):
 if not p.is_file() or p.stat().st_size>MAX or digest(p)!=want:raise ValueError('candidate missing or changed: '+str(p))
with cp.open('rb') as f:
 if sha(f.read(vp.stat().st_size))!=fb138['vendor_candidate_sha256'] or sha(f.read(gp.stat().st_size))!=fb138['generic_candidate_sha256'] or f.read(1):raise ValueError('combined stream layout changed')
def inflate(p):
 with gzip.open(p,'rb') as z:d=z.read(MAX+1)
 if len(d)>MAX:raise ValueError('ramdisk too large')
 return d
vendor,_,_=parse(inflate(vp));generic,_,_=parse(inflate(gp));visible={**vendor,**generic}
new='lib/modules/'+release;isolated=fb138['isolated_directory'].lstrip('/')
if isolated!='lib/modules/recovery-audio' or fb133['new_module_directory']!='/'+new:raise ValueError('unexpected module paths')
primary=j(133,'module-order.json')
load,deps,soft=check_manifest(visible,new,primary,release)
recovery=j(138,'recovery-module-paths.json')
if len(recovery)!=fb138['recovery_modules'] or len(load)!=fb138['primary_modules']:raise ValueError('module count mismatch')
for r in recovery:
 p=r['path'].lstrip('/');e=visible.get(p)
 if pathlib.PurePosixPath(p).parent.as_posix()!=isolated or not e or not stat.S_ISREG(e['mode']) or sha(e['data'])!=r['sha256']:raise ValueError('recovery module identity changed')
initref=j(112,'init-reference-review.json')
if sha(visible[initref['resolved_archive_path']]['data'])!=initref['elf']['sha256']:raise ValueError('stock init changed')
# Preserve stock partition metadata; only inspect original images.
def pad(n,page):return ((n+page-1)//page)*page
def range_hash(p,off,n):
 if off<0 or n<0 or off+n>p.stat().st_size:raise ValueError('invalid image segment range')
 h=hashlib.sha256()
 with p.open('rb') as f:
  f.seek(off)
  while n:
   d=f.read(min(n,1024*1024))
   if not d:raise ValueError('truncated image segment')
   h.update(d);n-=len(d)
 return h.hexdigest()
def footer_info(p):
 if p.stat().st_size<64:return {'present':False}
 with p.open('rb') as f:f.seek(-64,2);d=f.read(64)
 if d[:4]!=b'AVBf':return {'present':False,'qualification':'No footer at file end does not establish verification policy.'}
 magic,major,minor,original,off,size,reserved=struct.unpack('>4sIIQQQ28s',d)
 valid=original<=off and off+size<=p.stat().st_size-64 and size>=256
 return {'present':True,'version':[major,minor],'original_image_bytes':original,'vbmeta_offset':off,'vbmeta_bytes':size,'range_valid':valid}
bootrefs=[x for x in j(111,'stock-generic-ramdisk-review.json') if x.get('parsed') and x.get('ramdisk_sha256')]
vrefs=[x for x in j(107,'vendor-boot-discovery.json')['candidates'] if x.get('stock_dtb_match')]
if len(bootrefs)!=1 or len(vrefs)!=1:raise ValueError('ambiguous stock boot references')
br,vr=bootrefs[0],vrefs[0];boot=pathlib.Path(br['path']);vboot=pathlib.Path(vr['path'])
with boot.open('rb') as f:bh=f.read(4096)
with vboot.open('rb') as f:vh=f.read(4096)
if bh[:8]!=b'ANDROID!' or len(bh)<1580 or struct.unpack_from('<I',bh,40)[0]!=3 or br['header_version']!=3:raise ValueError('only stock boot header v3 is supported')
ks,rs,osversion,hs=struct.unpack_from('<4I',bh,8)
if hs!=1580 or not ks or rs!=br['ramdisk_bytes']:raise ValueError('stock boot header invalid')
bo=4096+pad(ks,4096);boot_end=bo+pad(rs,4096)
if range_hash(boot,bo,rs)!=br['ramdisk_sha256'] or boot_end>boot.stat().st_size:raise ValueError('stock boot ramdisk or range differs')
if vh[:8]!=b'VNDRBOOT' or len(vh)<2112 or struct.unpack_from('<I',vh,8)[0]!=3 or vr['version']!=3:raise ValueError('only stock vendor_boot header v3 is supported')
page,kaddr,raddr,vrs=struct.unpack_from('<4I',vh,12)
tags=struct.unpack_from('<I',vh,2076)[0];vhs,ds=struct.unpack_from('<II',vh,2096);dtaddr=struct.unpack_from('<Q',vh,2104)[0]
if page<2048 or page>65536 or page&(page-1) or page!=vr['page_size'] or vhs!=2112 or vrs!=vr['ramdisk_bytes'] or ds!=vr['dtb_bytes']:raise ValueError('stock vendor header differs')
voff=pad(vhs,page);doff=voff+pad(vrs,page);vend_end=doff+pad(ds,page)
if voff!=vr['ramdisk_offset'] or doff!=vr['dtb_offset'] or vend_end>vboot.stat().st_size or range_hash(vboot,voff,vrs)!=vr['ramdisk_sha256']:raise ValueError('vendor ramdisk layout differs')
stock_dt_hash=range_hash(vboot,doff,ds)
for r in vr['dtb_blobs']:
 if r['offset']+r['bytes']>ds or range_hash(vboot,doff+r['offset'],r['bytes'])!=r['sha256']:raise ValueError('stock vendor DT bundle changed')
# Verify the existing experimental merged DTB, but do not assume it is a
# production multi-board vendor_boot DTB bundle or select it for flashing.
native=get(97,'merged.NOT-FLASHABLE.dtb');hashes=j(98,'input-sha256.json')
if sha(native)!=hashes['native'] or sha(native)!=fb116['native_dtb_sha256']:raise ValueError('native DT candidate hash mismatch')
if len(native)<40:raise ValueError('truncated native DTB')
magic,total,structure,strings,reserve,version,last,cpuid,stringsz,structsz=struct.unpack_from('>10I',native)
if magic!=0xd00dfeed or not 40<=total<=len(native) or structure+structsz>total or strings+stringsz>total:raise ValueError('native DTB header invalid')
boot_est=4096+pad(image.stat().st_size,4096)+pad(gp.stat().st_size,4096)
vend_est_native=pad(vhs,page)+pad(vp.stat().st_size,page)+pad(len(native),page)
vend_est_stock=pad(vhs,page)+pad(vp.stat().st_size,page)+pad(ds,page)
boot_footer=footer_info(boot);vendor_footer=footer_info(vboot)
if any(x.get('present') and not x.get('range_valid') for x in (boot_footer,vendor_footer)):raise ValueError('stock AVB footer range invalid')
vbmeta=[]
for n in ('vbmeta.img','vbmeta_system.img','vbmeta_vendor.img'):
 p=boot.parent/n
 if p.is_file():
  with p.open('rb') as f:h=f.read(4)
  vbmeta.append({'path':str(p),'bytes':p.stat().st_size,'header_avb0':h==b'AVB0','sha256':digest(p)})
layout={'boot':{'stock_path':str(boot),'stock_file_bytes':boot.stat().st_size,'header_version':3,'header_size':hs,'page_size':4096,
 'stock_kernel_bytes':ks,'stock_ramdisk_bytes':rs,'stock_ramdisk_offset':bo,'stock_os_version_raw':osversion,'stock_payload_end':boot_end,
 'new_kernel_bytes':image.stat().st_size,'new_generic_ramdisk_bytes':gp.stat().st_size,'projected_aligned_payload_bytes':boot_est,
 'fits_stock_file_length_only':boot_est<=boot.stat().st_size,'avb_footer':boot_footer},
 'vendor_boot':{'stock_path':str(vboot),'stock_file_bytes':vboot.stat().st_size,'header_version':3,'header_size':vhs,'page_size':page,
 'kernel_address':hex(kaddr),'ramdisk_address':hex(raddr),'tags_address':hex(tags),'dtb_address':hex(dtaddr),'stock_ramdisk_bytes':vrs,
 'stock_dtb_bytes':ds,'stock_dtb_bundle_sha256':stock_dt_hash,'stock_dtb_blob_records':len(vr['dtb_blobs']),'stock_payload_end':vend_end,
 'new_vendor_ramdisk_bytes':vp.stat().st_size,'experimental_native_dtb_bytes':len(native),'projected_payload_with_native_single_dtb':vend_est_native,
 'projected_payload_with_stock_bundle':vend_est_stock,'fits_stock_file_length_native_only':vend_est_native<=vboot.stat().st_size,'avb_footer':vendor_footer},
 'vbmeta_files':vbmeta,'actual_partition_capacity_verified':False,'production_dtb_selected':False,'signing_or_verification_policy_modified':False,
 'qualification':'Aligned payload estimates only; stock image file length is not verified partition capacity. No AVB signing, boot image creation or changes to verification.'}
save('boot-packaging-preflight.json',layout)
# Read-only SELinux file-context lookup through the host libselinux library.
# No context application, enforcement changes, policy edits or permission grants.
policy=j(138,'security-policy-review.json')['policy_files_preserved']
for r in policy:
 if r['path'] not in visible or sha(visible[r['path']]['data'])!=r['sha256']:raise ValueError('security policy bytes changed')
context_names=('plat_file_contexts','system_ext_file_contexts','product_file_contexts','vendor_file_contexts','odm_file_contexts')
context_files=[];payloads=[]
for name in context_names:
 if name not in visible:continue
 d=visible[name]['data'];istext=b'\0' not in d
 try:d.decode('utf-8')
 except UnicodeDecodeError:istext=False
 context_files.append({'path':name,'sha256':sha(d),'bytes':len(d),'text':istext})
 if istext:payloads.append((name,d))
class Opt(ctypes.Structure):_fields_=[('type',ctypes.c_int),('value',ctypes.c_char_p)]
def lookup_contexts(lib,content,queries,tmp,name):
 p=tmp/name;p.write_bytes(content)
 option=Opt(3,str(p).encode());h=lib.selabel_open(0,ctypes.byref(option),1)
 if not h:return {'status':'OPEN_FAILED','errno':ctypes.get_errno(),'results':[]}
 rows=[]
 try:
  for path,mode in queries:
   ctx=ctypes.c_char_p();ctypes.set_errno(0)
   rc=lib.selabel_lookup_raw(h,ctypes.byref(ctx),path.encode(),mode)
   if rc==0 and ctx.value:
    val=ctx.value.decode(errors='replace');lib.freecon(ctx);rows.append({'path':path,'context':val,'status':'MATCH'})
   else:rows.append({'path':path,'context':None,'status':'NO_MATCH_OR_ERROR','errno':ctypes.get_errno()})
 finally:lib.selabel_close(h)
 return {'status':'LOOKUP_COMPLETED','results':rows}
queries=[('/lib/modules',stat.S_IFDIR),('/'+new,stat.S_IFDIR),('/'+isolated,stat.S_IFDIR),('/vendor/lib/modules',stat.S_IFDIR)]
queries += [('/'+new+'/'+x['file'],stat.S_IFREG) for x in primary]
for r in recovery:
 queries.append((r['path'],stat.S_IFREG));queries.append(('/vendor/lib/modules/'+pathlib.PurePosixPath(r['path']).name,stat.S_IFREG))
lookups={};lookup_available=False
try:
 lib=ctypes.CDLL('libselinux.so.1',use_errno=True)
 lib.selabel_open.argtypes=[ctypes.c_uint,ctypes.POINTER(Opt),ctypes.c_uint];lib.selabel_open.restype=ctypes.c_void_p
 lib.selabel_lookup_raw.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_char_p),ctypes.c_char_p,ctypes.c_int];lib.selabel_lookup_raw.restype=ctypes.c_int
 lib.freecon.argtypes=[ctypes.c_char_p];lib.selabel_close.argtypes=[ctypes.c_void_p]
 lookup_available=True
 with tempfile.TemporaryDirectory(prefix='fb139-contexts-') as td:
  tmp=pathlib.Path(td)
  for n,d in payloads:
   if d.strip():lookups[n]=lookup_contexts(lib,d,queries,tmp,n)
  if payloads and len(payloads)==len(context_files):
   joined=b''.join(d.rstrip(b'\n')+b'\n' for _,d in payloads)
   lookups['combined_offline_model']=lookup_contexts(lib,joined,queries,tmp,'combined.file_contexts')
except (OSError,AttributeError) as e:
 lookups['tool_error']={'status':'UNAVAILABLE','message':str(e)}
combined_lookup=lookups.get('combined_offline_model',{});matches={x['path']:x['context'] for x in combined_lookup.get('results',[])}
comparisons=[]
for r in recovery:
 p=r['path'];v='/vendor/lib/modules/'+pathlib.PurePosixPath(p).name
 a,b=matches.get(v),matches.get(p)
 comparisons.append({'module':r['module'],'old_path':v,'old_context':a,'new_path':p,'new_context':b,
  'comparison':'SAME' if a and a==b else 'DIFFERENT' if a and b else 'UNRESOLVED'})
save('selinux-context-preflight.json',{'context_files':context_files,'host_lookup_available':lookup_available,'lookups':lookups,'recovery_comparisons':comparisons,
 'policy_files_unchanged':True,'runtime_label_verified':False,'permission_verified':False,'qualification':'Host libselinux path lookup is an offline approximation of split Android contexts. It does not prove actual initramfs labels, domain permissions or successful module loading.'})
counts=dict(collections.Counter(x['comparison'] for x in comparisons))
blockers=['Production DTB bundle/board selection not validated','Actual boot/vendor_boot partition capacities unverified','AVB signing/verification integration not validated','SELinux runtime labels and module loading permission unverified','Actual first-stage and recovery runtime not validated']
if boot_est>boot.stat().st_size:blockers.append('Projected boot payload exceeds stock image file length')
if vend_est_native>vboot.stat().st_size:blockers.append('Projected vendor_boot payload exceeds stock image file length')
if counts.get('DIFFERENT') or counts.get('UNRESOLVED'):blockers.append('Recovery file-context comparison requires review')
summary={'kernel_release':release,'stock_boot_header_version':3,'stock_vendor_boot_header_version':3,'kernel_image_sha256':fb101['image_sha256'],
 'primary_modules':len(load),'recovery_modules':len(recovery),'native_dtb_sha256':sha(native),'stock_dtb_bundle_sha256':stock_dt_hash,
 'boot_projected_payload_bytes':boot_est,'vendor_boot_projected_payload_native_dtb_bytes':vend_est_native,'stock_boot_file_bytes':boot.stat().st_size,'stock_vendor_boot_file_bytes':vboot.stat().st_size,
 'context_comparison':counts,'host_context_lookup_available':lookup_available,'stock_headers_and_payload_hashes_pass':True,'packaging_estimates_completed':True,
 'production_dtb_selected':False,'partition_capacity_verified':False,'boot_images_created':False,'avb_modified':False,'selinux_policy_modified':False,
 'runtime_selinux_verified':False,'first_stage_runtime_verified':False,'flash_ready':False,'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
save('packaging-inputs.json',{'kernel':{'path':str(image),'sha256':fb101['image_sha256']},'generic_ramdisk':{'path':str(gp),'sha256':fb138['generic_candidate_sha256']},
 'vendor_ramdisk':{'path':str(vp),'sha256':fb138['vendor_candidate_sha256']},'experimental_dtb':{'report':'K17555-fast-batch97-reports-q6mgyv5u','member':'merged.NOT-FLASHABLE.dtb','sha256':sha(native)},
 'production_dtb_selected':False,'blockers':blockers,'flash_ready':False})
(out/'status').write_text('BOOT PACKAGING PREFLIGHT COMPLETED; PRODUCTION DTB/CAPACITY/SELINUX/RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB139: header=3/3; modules={len(load)+len(recovery)}; boot payload={boot_est}; vendor payload={vend_est_native}; contexts={counts}; blockers={len(blockers)}')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
