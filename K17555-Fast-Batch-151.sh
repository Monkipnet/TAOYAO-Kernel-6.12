#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch151-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,struct
base,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',133:'4AiAZSE1',138:'2OceJxcq',147:'ISkcKAPU',148:'masIVmNE',149:'xpkKiTWn'}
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
# Read-only preservation audit. Never attempts device boot, signing,
# policy changes or image reconstruction.
release='6.12.96-taoyao'
prior=j(101); old=j(148); auth=j(149); pair=j(148,'final-pair.json')
validation=j(148,'final-image-validation.json')
require(all(x.get('kernel_release')==release for x in (prior,old,auth,pair)), 'kernel release mismatch')
require(old['image_validation_pass'] and auth['final_pair_identity_pass'] and old['stock_fstab_exact'] and old['native_dtb_property_exact'],'FB148/149 baseline incomplete')
require(not any(x.get('flash_ready') for x in (old,auth,pair)),'unexpected baseline change')
require(auth['verification_policy_modified']==False and auth['candidate_images_modified']==False,'FB149 preservation evidence differs')
config=(build/'.config').read_bytes()
require(config==get(100,'config.after'),'build config changed since FB100')
require(digest(build/'arch/arm64/boot/Image')==prior['image_sha256'] and digest(build/'Module.symvers')==prior['module_symvers_sha256'],'native build identity changed')
cfg={}
for line in config.decode().splitlines():
 if line.startswith('CONFIG_') and '=' in line:
  k,val=line.split('=',1);cfg[k]=val
 elif line.startswith('# CONFIG_') and line.endswith(' is not set'):
  cfg[line.split()[1]]='n'
groups={
 'verified_storage':['BLK_DEV_DM','DM_VERITY','DM_VERITY_FEC','FS_VERITY','CRYPTO_SHA256','CRYPTO_SHA512'],
 'encrypted_storage':['DM_CRYPT','DM_DEFAULT_KEY','FS_ENCRYPTION','FS_ENCRYPTION_ALGS','FS_ENCRYPTION_INLINE_CRYPT','BLK_INLINE_ENCRYPTION','BLK_INLINE_ENCRYPTION_FALLBACK','KEYS','CRYPTO_AES','CRYPTO_XTS'],
 'selinux':['SECURITY','SECURITY_SELINUX','DEFAULT_SECURITY_SELINUX','INTEGRITY'],
 'filesystem_support':['EROFS_FS','EROFS_FS_SECURITY','EXT4_FS','EXT4_FS_SECURITY','F2FS_FS','F2FS_FS_SECURITY'],
 'ufs_crypto_core':['SCSI_UFSHCD','SCSI_UFS_CRYPTO'],
 'module_signing_support':['MODULE_SIG','MODULE_SIG_ALL']
}
checks={group:[{'option':'CONFIG_'+k,'expected':'y','actual':cfg.get('CONFIG_'+k,'absent'),'pass':cfg.get('CONFIG_'+k)=='y'} for k in ks] for group,ks in groups.items()}
checks['selinux'].append({'option':'CONFIG_LSM','expected':'selinux in LSM list','actual':cfg.get('CONFIG_LSM','absent'),'pass':'selinux' in cfg.get('CONFIG_LSM','').strip('"').split(',')})
config_pass=all(v['pass'] for rows in checks.values() for v in rows)
save('security-config.json',{'config_sha256':sha(config),'matches_fb100_exactly':True,'checks':checks,'selected_prerequisites_pass':config_pass,'module_signature_force':cfg.get('CONFIG_MODULE_SIG_FORCE','absent'),'module_signature_hash':cfg.get('CONFIG_MODULE_SIG_HASH','absent'),'selinux_develop':cfg.get('CONFIG_SECURITY_SELINUX_DEVELOP','absent'),'runtime_enforcement_verified':False})
# Use exact FB148 staged pair; image sections are bound to prior byte hashes.
images={pathlib.Path(x['path']).name:x for x in pair['images']}
require(set(images)=={'boot.NOT-FLASHABLE.img','vendor_boot.NOT-FLASHABLE.img'} and len(pair['images'])==2,'invalid pair inventory')
sections={}
for kind in ('boot','vendor_boot'):
 ref=images[kind+'.NOT-FLASHABLE.img'];p=pathlib.Path(ref['path']);v=validation[kind]
 require(ref['sha256']==v['sha256'] and ref['bytes']==v['bytes'] and p.stat().st_size==ref['bytes'] and digest(p)==ref['sha256'],'image identity differs: '+kind)
 require(not footer(p)['present'],'unexpected candidate footer')
 h=readrange(p,0,1580 if kind=='boot' else 2112)
 if kind=='boot':
  require(h[:8]==b'ANDROID!' and u32(h,40)==3 and u32(h,20)==1580,'boot header mismatch')
  sizes=[u32(h,8),u32(h,12)];names=['kernel','generic_ramdisk']
 else:
  require(h[:8]==b'VNDRBOOT' and u32(h,8)==3 and u32(h,12)==4096 and u32(h,2096)==2112,'vendor boot header mismatch')
  sizes=[u32(h,24),u32(h,2100)];names=['vendor_ramdisk','experimental_merged_dtb']
 pos=4096;require(len(v['components'])==len(names),'component count differs')
 for n,size,r in zip(names,sizes,v['components']):
  require(r['component']==n and r['offset']==pos and r['bytes']==size and size>0,'component layout differs')
  d=readrange(p,pos,size);require(sha(d)==r['sha256'],'component hash differs: '+n)
  sections[n]=d;pos+=pad(size,4096)
 require(pos==p.stat().st_size,'image extent differs')
require(sha(sections['kernel'])==prior['image_sha256'],'boot kernel identity differs')
def inflate(d):
 require(d[:2]==b'\x1f\x8b','unsupported ramdisk format')
 with gzip.GzipFile(fileobj=io.BytesIO(d)) as z:data=z.read(MAX+1)
 require(len(data)<=MAX,'ramdisk too large')
 return data
vendor,_,_=parse(inflate(sections['vendor_ramdisk']))
generic,_,_=parse(inflate(sections['generic_ramdisk']))
visible={**vendor,**generic}
fstab=j(147,'fstab-restoration.json'); paths={r['path']:r for r in fstab['paths']}
require(set(paths)=={'first_stage_ramdisk/fstab.default','first_stage_ramdisk/fstab.emmc'} and fstab['unrelated_entries_unchanged'],'invalid fstab baseline')
for p,r in paths.items():
 require(p in visible and stat.S_ISREG(visible[p]['mode']) and sha(visible[p]['data'])==r['verified_stock_sha256']==r['effective_candidate_sha256'],'fstab changed: '+p)
dt=j(147,'stock-dtb-restoration.json')
native=sections['experimental_merged_dtb']
require(sha(native)==dt['native_merged_sha256'],'native DTB provenance differs')
require(sha(nodes(native)['/firmware/android/fstab/vendor']['fsmgr_flags'])==dt['verified_stock_property_sha256'],'native DT fstab property changed')
# Confirm the preserved early storage/crypto closure and audit signature trailers.
records=j(133,'module-order.json')
mp='lib/modules/'+release
load,deps,soft=check_manifest(visible,mp,records,release)
recovery=j(138,'recovery-module-paths.json')
require(len(load)==old['primary_modules']==pair['native_primary_modules'] and len(recovery)==old['recovery_modules']==pair['native_recovery_modules'],'module count mismatch')
module_paths=[mp+'/'+n for n in load]
for r in recovery:
 p=r['path'].lstrip('/')
 require(p in visible and stat.S_ISREG(visible[p]['mode']) and sha(visible[p]['data'])==r['sha256'],'recovery module changed: '+p)
 module_paths.append(p)
require(len(set(module_paths))==len(module_paths),'module path duplicates')
signatures=[{'path':p,'signature_trailer_present':visible[p]['data'].endswith(b'~Module signature appended~\n')} for p in module_paths]
signed=sum(x['signature_trailer_present'] for x in signatures)
required=['qcom-scm.ko','hwkm.ko','qcom_ice.ko','ufshcd-crypto-qti.ko','ufs-qcom.ko']
storage=[{'module':n,'load_index':load.index(n) if n in load else None,'present':n in load} for n in required]
storage_options={k:cfg.get(k,'absent') for k in ('CONFIG_QCOM_SCM','CONFIG_SCSI_UFS_QCOM','CONFIG_SCSI_UFS_CRYPTO_QTI')}
storage_order=[x['load_index'] for x in storage if x['present']]
storage_pass=all(x['present'] for x in storage) and storage_order==sorted(storage_order) and all(v=='m' for v in storage_options.values())
save('early-storage-crypto.json',{'modules':storage,'module_config':storage_options,'manifest_hard_edges':sum(map(len,deps.values())),'manifest_soft_edges':len(soft),'required_module_inventory_pass':storage_pass,'hardware_key_provisioning_verified':False,'probe_runtime_verified':False})
save('module-signature-inventory.json',{'total_modules':len(signatures),'signature_trailers_present':signed,'modules':signatures,'cryptographic_signature_verification_performed':False,'kernel_trusted_key_match_verified':False,'note':'Trailer presence is structural evidence only.'})
# Prior policy preservation is evidence, not proof of enforcement on hardware.
policy=j(138);require(policy['security_policy_unchanged'],'prior policy preservation evidence missing')
require(sha(sections['generic_ramdisk'])==policy['generic_candidate_sha256'],'generic ramdisk changed since FB138')
# No DTBO selection repeated: only describe the unchanged layout contract.
total=struct.unpack_from('>I',native,4)[0]
require(40<=total<=len(native) and not any(native[total:]),'candidate DTB has unexpected trailing data')
save('boot-layout-contract.json',{'historical_stock_dtb_index':pair['historical_stock_dtb_index'],'stock_dtb_count':len(dt['stock_bundle']),'candidate_dtb_count':1,'candidate_dtb_index':0,'stock_dtbo_index_reused':pair['historical_stock_dtbo_index'],'firmware_selection_algorithm_verified':False,'note':'A historical stock index does not prove a direct indexing algorithm. Actual firmware acceptance remains unknown.'})
blockers=['Candidate AVB authentication and device-trusted authorization not established','Firmware acceptance of native DTB layout not verified','SELinux enforcement, FBE key provisioning and first-stage runtime not verified']
if not config_pass:blockers.append('Selected kernel security prerequisites incomplete')
if not storage_pass:blockers.append('Early storage/crypto module inventory or configuration incomplete')
if signed!=len(signatures):blockers.append('One or more module signature trailers absent; review provenance')
summary={'kernel_release':release,'build_config_unchanged':True,'existing_image_and_symvers_unchanged':True,'final_pair_identity_pass':True,'selected_security_prerequisites_pass':config_pass,'storage_crypto_inventory_pass':storage_pass,'fstab_exact_stock':True,'dt_fstab_property_exact_stock':True,'prior_security_policy_preservation_evidence':True,'generic_ramdisk_unchanged':True,'module_count':len(signatures),'module_signature_trailers':signed,'module_signature_trust_verified':False,'stock_avb_chain_tool_pass_from_fb149':auth['stock_chain_tool_pass'],'candidate_avb_authenticated':False,'device_trust_anchor_verified':False,'bootloader_acceptance_verified':False,'selinux_runtime_verified':False,'fbe_runtime_verified':False,'development_boot_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,'security_changes':0,'blockers':blockers,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
static_pass=config_pass and storage_pass and signed==len(signatures)
(out/'status').write_text(('STATIC PRESERVATION AUDIT PASS' if static_pass else 'STATIC PRESERVATION AUDIT NEEDS REVIEW')+'; DEVICE TRUST AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB151: config={config_pass}; storage_crypto={storage_pass}; fstab=2/2; module_signature_trailers={signed}/{len(signatures)}; AVB trust=UNVERIFIED; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
