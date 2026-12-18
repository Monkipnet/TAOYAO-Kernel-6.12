#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB148-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch148-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn',141:'OmpvajEo',142:'3ujQXxoY',143:'UAdLALoM',144:'G4teOC6P','145.2':'4ZmKnLGK',146:'4fdisAEr',147:'ISkcKAPU'}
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
a,b,c,d,e,f,g=(j(i) for i in (101,138,139,142,144,'145.2',147))
require(len({x['kernel_release'] for x in (a,b,c,d,e,f,g)})==1,'release mismatch')
release=a['kernel_release']
require(g['vendor_boot_reintegrated'] and g['known_stock_dtb_delta_restored'] and g['stock_fstab_files_restored']==2 and g['ramdisk_conflicts']==0,'FB147 baseline incomplete')
require(f['stock_vendor_boot_payload_hash_verified'] and f['stock_vendor_boot_avbtool_pass'] and g['verified_stock_avb_pass'],'verified stock baseline incomplete')
require(e['native_overlay_selector_pass'] and e['stock_dtbo_index']==22 and e['zijin_dtbo_index_excluded']==23,'TAOYAO DTBO provenance differs')
layout=j(139,'boot-packaging-preflight.json');final=j(147,'candidate-image.json');fstab=j(147,'fstab-restoration.json');dt=j(147,'stock-dtb-restoration.json')
require(final['sha256']==g['candidate_sha256'] and final['path']==g['candidate_path'] and not final['avb_signed'],'FB147 candidate manifest mismatch')
stock_boot=pathlib.Path(layout['boot']['stock_path']);stock_vendor=pathlib.Path(f['recovered_path'])
stock_dtbo=stock_boot.parent/'dtbo.img';stock_vbmeta=[x for x in layout['vbmeta_files'] if pathlib.Path(x['path']).name=='vbmeta.img']
require(len(stock_vbmeta)==1,'missing stock vbmeta')
recovery=[x for x in j('145.2','source-discovery.json')['results'] if x.get('status')=='MATCH']
require(len(recovery)==1,'ambiguous verified vendor boot reference')
stock_expected={stock_boot:d['stock_images_sha256'][str(stock_boot)],stock_vendor:recovery[0]['sha256'],stock_dtbo:j(140,'stock-dtbo-review.json')['sha256'],pathlib.Path(stock_vbmeta[0]['path']):stock_vbmeta[0]['sha256']}
for p,h in stock_expected.items():require(digest(p)==h,'verified stock reference changed: '+str(p))
require(set(e['stock_avb_payload_matches'])=={'boot','dtbo'},'FB144 stock AVB baseline mismatch')
bootref=final['generic_boot_companion'];prior=[x for x in d['images'] if pathlib.Path(x['path']).name=='boot.NOT-FLASHABLE.img']
require(len(prior)==1 and prior[0]==bootref,'FB142 boot companion mismatch')
bp=pathlib.Path(bootref['path']);vp=pathlib.Path(final['path'])
require(bp.stat().st_size==bootref['bytes'] and digest(bp)==bootref['sha256'],'boot image changed')
require(vp.stat().st_size==final['bytes'] and digest(vp)==final['sha256'],'vendor boot image changed')
require(not footer(bp)['present'] and not footer(vp)['present'],'unexpected candidate AVB footer')
# Independently unpack the final pair using the preserved v3 headers.
def header_compare(new,old,allowed):
 changed=[i for i,(x,y) in enumerate(zip(new,old)) if x!=y]
 require(len(new)==len(old) and set(changed)<=allowed,'unexpected header metadata change')
 return changed
bh=readrange(bp,0,1580);vh=readrange(vp,0,2112)
require(bh[:8]==b'ANDROID!' and u32(bh,40)==3 and u32(bh,20)==1580,'invalid boot v3 header')
require(vh[:8]==b'VNDRBOOT' and u32(vh,8)==3 and u32(vh,12)==4096 and u32(vh,2096)==2112,'invalid vendor_boot v3 header')
bd=header_compare(bh,readrange(stock_boot,0,1580),set(range(8,16)))
vd=header_compare(vh,readrange(stock_vendor,0,2112),set(range(24,28))|set(range(2100,2104)))
def unpack(p,h,names,sizes):
 require(not any(readrange(p,len(h),pad(len(h),4096)-len(h))),'nonzero header padding')
 pos=pad(len(h),4096);rows=[];data={}
 for label,size in zip(names,sizes):
  require(0<size<=MAX,'invalid section size')
  blob=readrange(p,pos,size)
  require(not any(readrange(p,pos+size,pad(size,4096)-size)),'nonzero component padding')
  rows.append({'component':label,'offset':pos,'bytes':size,'sha256':sha(blob)})
  data[label]=blob;pos+=pad(size,4096)
 require(pos==p.stat().st_size,'trailing or truncated candidate payload')
 return rows,data
br,bc=unpack(bp,bh,['kernel','generic_ramdisk'],[u32(bh,8),u32(bh,12)])
vr,vc=unpack(vp,vh,['vendor_ramdisk','experimental_merged_dtb'],[u32(vh,24),u32(vh,2100)])
require(br==bootref['components'] and sha(bc['kernel'])==a['image_sha256'] and bc['kernel'][56:60]==b'ARM\x64','kernel/generic image identity differs')
require(sha(bc['generic_ramdisk'])==b['generic_candidate_sha256'] and sha(vc['vendor_ramdisk'])==final['vendor_ramdisk_sha256'],'ramdisk hash differs')
require(sha(vc['experimental_merged_dtb'])==dt['native_merged_sha256']==final['experimental_merged_dtb_sha256'],'native DTB hash differs')
require(digest(build/'arch/arm64/boot/Image')==a['image_sha256'] and digest(build/'Module.symvers')==a['module_symvers_sha256'] and (build/'.config').read_bytes()==get(100,'config.after'),'kernel build identity changed')
# Verify the exact effective fstab and compiled module inventory, without
# recreating the ramdisk, changing policy or loading any module.
def inflate(data):
 require(data[:2]==b'\x1f\x8b','unsupported ramdisk compression')
 with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:d=z.read(MAX+1)
 require(len(d)<=MAX,'inflated ramdisk exceeds bound')
 return d
v,_,_=parse(inflate(vc['vendor_ramdisk']));generic,_,_=parse(inflate(bc['generic_ramdisk']));visible={**v,**generic}
paths={x['path']:x for x in fstab['paths']}
require(set(paths)=={'first_stage_ramdisk/fstab.default','first_stage_ramdisk/fstab.emmc'} and fstab['unrelated_entries_unchanged'],'restored fstab inventory differs')
for p,r in paths.items():
 require(p in visible and sha(visible[p]['data'])==r['verified_stock_sha256']==r['effective_candidate_sha256'],'effective restored fstab differs')
node='/firmware/android/fstab/vendor';prop='fsmgr_flags'
require(sha(nodes(vc['experimental_merged_dtb'])[node][prop])==dt['verified_stock_property_sha256'],'effective restored DT flag differs')
primary=j(133,'module-order.json')
load,_,_=check_manifest(visible,'lib/modules/'+release,primary,release)
recovery_modules=j(138,'recovery-module-paths.json')
require(len(load)==g['primary_modules']==b['primary_modules'] and len(recovery_modules)==g['recovery_modules']==b['recovery_modules'],'module inventory count differs')
for r in recovery_modules:
 p=r['path'].lstrip('/');require(p in visible and sha(visible[p]['data'])==r['sha256'],'recovery module identity differs')
save('final-image-validation.json',{'boot':{'path':str(bp),'bytes':bp.stat().st_size,'sha256':digest(bp),'header_version':3,'changed_header_byte_offsets':bd,'components':br},'vendor_boot':{'path':str(vp),'bytes':vp.stat().st_size,'sha256':digest(vp),'header_version':3,'changed_header_byte_offsets':vd,'components':vr},'verified_stock_references':[{'path':str(p),'sha256':h} for p,h in stock_expected.items()],'stock_fstab_exact':True,'native_dt_property_exact':True,'primary_modules':len(load),'recovery_modules':len(recovery_modules),'candidate_avb_authenticated':False,'stock_payload_hash_evidence_pass':True,'trusted_device_key_verified':False})
# Device evidence: strictly read-only, only if a unique owner-connected
# TAOYAO is found in its existing mode. No reboot, root, flash, boot,
# partition writes, remount or bootloader state changes.
def choose_tool(var,windows_name,linux_name):
 override=os.environ.get(var)
 if override:return override if pathlib.Path(override).is_file() or shutil.which(override) else None
 for p in (pathlib.Path('/mnt/c/ADB/platform-tools')/windows_name,pathlib.Path('/mnt/d/ADB/platform-tools')/windows_name):
  if p.is_file():return str(p)
 return shutil.which(linux_name)
def run(argv,timeout=10):
 try:
  r=subprocess.run(argv,capture_output=True,timeout=timeout)
  return r.returncode,r.stdout,r.stderr
 except (subprocess.TimeoutExpired,OSError):return -1,b'',b''
def txt(b):return b.decode(errors='replace').strip()
def select(tool,kind):
 if not tool:return None,'TOOL_UNAVAILABLE'
 rc,output,_=run([tool,'devices'],15)
 if rc:return None,'LIST_FAILED'
 rows=[]
 for line in txt(output).splitlines():
  x=line.split()
  if len(x)>=2 and x[1] in ('device','unauthorized','offline','recovery','sideload','fastboot'):rows.append((x[0],x[1]))
 override=os.environ.get('TAOYAO_ADB_SERIAL' if kind=='adb' else 'TAOYAO_FASTBOOT_SERIAL')
 if override:rows=[r for r in rows if r[0]==override]
 if len(rows)!=1:return None,'NO_DEVICE' if not rows else 'MULTIPLE_DEVICES'
 serial,state=rows[0]
 if state not in (('device','recovery') if kind=='adb' else ('fastboot',)):return None,state.upper()
 return serial,'CONNECTED'
needed={'boot_a':bp.stat().st_size,'boot_b':bp.stat().st_size,'vendor_boot_a':vp.stat().st_size,'vendor_boot_b':vp.stat().st_size}
caps={};props={};identity=False;mode='NONE';adb_state=fastboot_state='NOT_QUERIED'
adb=choose_tool('TAOYAO_ADB','adb.exe','adb');fastboot=choose_tool('TAOYAO_FASTBOOT','fastboot.exe','fastboot')
serial,fastboot_state=select(fastboot,'fastboot')
if serial:
 args=[fastboot,'-s',serial];mode='FASTBOOT'
 def getvar(key):
  rc,so,se=run(args+['getvar',key])
  if rc:return None
  for line in txt(so+b'\n'+se).splitlines():
   m=re.match(r'^(?:\(bootloader\)\s*)?'+re.escape(key)+r':\s*(.*?)\s*$',line)
   if m:return m[1]
  return None
 props['product']=getvar('product')
 identity=(props.get('product') or '').lower()=='taoyao'
 if identity:
  for key in ('current-slot','slot-count','secure','unlocked','is-userspace','hw-revision'):
   props[key]=getvar(key)
  for key in needed:
   val=getvar('partition-size:'+key)
   if val and re.fullmatch(r'0[xX][0-9a-fA-F]+|[0-9]+',val):
    sz=int(val,16 if val.lower().startswith('0x') else 10)
    if 0<sz<=2**40:caps[key]=sz
elif fastboot_state in ('NO_DEVICE','TOOL_UNAVAILABLE','LIST_FAILED'):
 serial,adb_state=select(adb,'adb')
 if serial:
  args=[adb,'-s',serial];mode='ADB'
  def getprop(k):
   rc,so,_=run(args+['shell','getprop',k]);return txt(so) if rc==0 else None
  for key in ('ro.product.device','ro.product.vendor.device','ro.product.system.device'):
   props[key]=getprop(key)
  identity=any((props.get(k) or '').lower()=='taoyao' for k in props)
  if identity:
   for key in ('ro.boot.hardware.sku','ro.boot.dtb_idx','ro.boot.dtbo_idx','ro.boot.slot_suffix','ro.boot.verifiedbootstate','ro.boot.vbmeta.device_state','ro.boot.flash.locked'):
    props[key]=getprop(key)
   for key in needed:
    rc,so,_=run(args+['shell','blockdev','--getsize64','/dev/block/by-name/'+key])
    val=txt(so)
    if rc==0 and re.fullmatch(r'[0-9]+',val) and 0<int(val)<=2**40:caps[key]=int(val)
capacity_complete=bool(identity and all(k in caps for k in needed))
payload_fits=bool(capacity_complete and all(caps[k]>=needed[k] for k in needed))
capacity_rows=[{'partition':k,'candidate_payload_bytes':n,'reported_partition_bytes':caps.get(k),'payload_fits':caps[k]>=n if k in caps else None} for k,n in needed.items()]
save('bootloader-readiness.json',{'device_mode':mode,'adb_state':adb_state,'fastboot_state':fastboot_state,'device_product_identity_match':identity,'properties':props,'partition_sizes':capacity_rows,'capacity_complete':capacity_complete,'candidate_payload_fits_reported_capacity':payload_fits,'physical_board_selection_verified':False,'bootloader_acceptance_verified':False,'candidate_avb_authenticated':False,'runtime_verified':False,'device_writes':0,'qualification':'Read-only queries in existing mode. Reported capacities do not establish room for eventual authenticated image metadata, firmware overlay behavior or bootloader acceptance.'})
# Package the unchanged pair in a dedicated directory, not in the report
# archive. These are inspection fixtures only; no flashable package.
dest=stage/out.name;require(not dest.exists(),'destination exists')
require(shutil.disk_usage(stage).free>=bp.stat().st_size+vp.stat().st_size+1024*1024,'insufficient staging space')
tmp=pathlib.Path(tempfile.mkdtemp(prefix='.fb148-',dir=stage))
try:
 images=[]
 for src,ref in ((bp,bootref),(vp,final)):
  target=tmp/src.name;shutil.copyfile(src,target)
  require(digest(target)==ref['sha256'],'staged pair copy changed')
  images.append({'path':str(dest/src.name),'bytes':target.stat().st_size,'sha256':ref['sha256']})
 blockers=['Candidate AVB authentication and device trust not established','Physical board/firmware DTB and DTBO selection behavior not verified','Android first-stage/recovery runtime and SELinux permissions not verified']
 if not capacity_complete:blockers.append('Actual boot/vendor_boot A/B partition capacities not fully reported')
 elif not payload_fits:blockers.append('Candidate payload exceeds a reported partition capacity')
 manifest={'kernel_release':release,'images':images,'stock_target':'TAOYAO','historical_stock_dtb_index':7,'historical_stock_dtbo_index':22,'boot_header_version':3,'vendor_boot_header_version':3,'native_primary_modules':len(load),'native_recovery_modules':len(recovery_modules),'restored_stock_fstab_exact':True,'stock_avb_payload_evidence_pass':True,'candidate_avb_authenticated':False,'physical_board_verified':False,'actual_bootloader_acceptance_verified':False,'runtime_verified':False,'flash_ready':False,'blockers':blockers}
 (tmp/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 (tmp/'SHA256SUMS').write_text(''.join(x['sha256']+'  '+pathlib.Path(x['path']).name+'\n' for x in images))
 (tmp/'NOT-FLASHABLE.txt').write_text('Offline inspection pair only. Do not boot or flash.\n'+'\n'.join(blockers)+'\n')
 tmp.rename(dest)
except BaseException:
 shutil.rmtree(tmp,ignore_errors=True);raise
save('final-pair.json',manifest)
summary={'kernel_release':release,'final_pair_staged':True,'image_validation_pass':True,'stock_avb_payload_evidence_pass':True,'stock_fstab_exact':True,'native_dtb_property_exact':True,'primary_modules':len(load),'recovery_modules':len(recovery_modules),'capacity_complete':capacity_complete,'payload_fits_reported_capacity':payload_fits,'candidate_avb_authenticated':False,'bootloader_acceptance_verified':False,'physical_board_verified':False,'runtime_verified':False,'flash_ready':False,'device_writes':0,'build_performed':False,'blockers':blockers,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('FINAL OFFLINE BOOT PAIR VALIDATION PASS; BOOTLOADER READINESS UNVERIFIED; NOT FLASHABLE\n')
print(f"FB148: images=2/2; modules={len(load)+len(recovery_modules)}; stock AVB evidence PASS; device={mode}; capacity={capacity_complete}/{payload_fits}; candidate AVB=UNVERIFIED")
print('PAIR: '+str(dest))
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
