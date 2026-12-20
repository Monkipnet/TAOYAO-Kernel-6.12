#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB152-NOT-FLASHABLE}
umask 077
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch152-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$OUT" "$STAGE" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,struct,subprocess,tempfile,shutil,os
base,build,out,stage=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',133:'4AiAZSE1',138:'2OceJxcq',147:'ISkcKAPU',148:'masIVmNE',149:'xpkKiTWn',151:'EW8fvwVd'}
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
# Offline native module signing using only the already-built kernel key.
# No AVB signing, boot image creation or device operations.
release='6.12.96-taoyao'
prior=j(101); old=j(148); auth=j(149); pair=j(148,'final-pair.json')
validation=j(148,'final-image-validation.json')
require(all(x.get('kernel_release')==release for x in (prior,old,auth,pair)), 'kernel release mismatch')
require(old['image_validation_pass'] and auth['final_pair_identity_pass'] and old['stock_fstab_exact'] and old['native_dtb_property_exact'],'FB148/149 baseline incomplete')
require(not any(x.get('flash_ready') for x in (old,auth,pair)),'unexpected baseline change')
require(auth['verification_policy_modified']==False and auth['candidate_images_modified']==False,'FB149 preservation evidence differs')
fb151=j(151)
require(fb151['kernel_release']==release and fb151['final_pair_identity_pass'] and fb151['selected_security_prerequisites_pass'] and fb151['storage_crypto_inventory_pass'] and fb151['module_count']==58 and fb151['module_signature_trailers']==0 and not fb151['flash_ready'],'FB151 baseline incomplete')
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
require(config_pass,'kernel prerequisites changed')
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
require(len(set(module_paths))==len(module_paths)==58,'module path duplicates or count mismatch')
MARK=b'~Module signature appended~\n'
def run(args,what,timeout=60):
 env=os.environ.copy();env.pop('KBUILD_SIGN_PIN',None)
 try:r=subprocess.run([str(x) for x in args],input=b'',stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,env=env)
 except (OSError,subprocess.TimeoutExpired):raise ValueError(what+' unavailable or timed out') from None
 require(r.returncode==0,what+' failed (no private key output retained)')
 return r.stdout
def split_sig(signed,original):
 require(signed.endswith(MARK) and len(signed)>len(MARK)+12,'missing module signature trailer')
 trailer_end=len(signed)-len(MARK);header=signed[trailer_end-12:trailer_end]
 algo,hashid,kind,signer,keyid,pad0,pad1,pad2,siglen=struct.unpack('>8BI',header)
 require(kind==2 and signer==keyid==pad0==pad1==pad2==0 and siglen>0,'unexpected module signature format')
 start=trailer_end-12-siglen
 require(start==len(original) and signed[:start]==original,'signed ELF prefix differs')
 return signed[start:trailer_end-12]
def new_record(v,replacement):
 require(stat.S_ISREG(v['mode']) and v['nlink']==1,'module entry is not independent regular file')
 header=v['record'][:110];meta=list(v['meta']);meta[6]=len(replacement)
 require(len(replacement)<2**32,'module size exceeds newc limit')
 if header[:6]==b'070702':meta[12]=sum(replacement)&0xffffffff
 name_end=align(110+meta[11])
 return header[:6]+b''.join(f'{x:08x}'.encode() for x in meta)+v['record'][110:name_end]+replacement+b'\0'*(align(len(replacement))-len(replacement))
def repack(original,entries,order,trailer,replacements):
 if not replacements:return original
 raw=b''.join(new_record(entries[p],replacements[p]) if p in replacements else entries[p]['record'] for p in order)+trailer
 require(len(raw)<=MAX,'new ramdisk exceeds bound')
 new=gzip.compress(raw,compresslevel=6,mtime=0)
 rebuilt,new_order,new_trailer=parse(inflate(new))
 require(new_order==order and set(rebuilt)==set(entries) and new_trailer==trailer,'ramdisk inventory/order changed')
 for p in order:
  if p not in replacements:require(rebuilt[p]['record']==entries[p]['record'],'unrelated record changed: '+p)
  else:
   v=entries[p];w=rebuilt[p]
   require(w['data']==replacements[p] and w['meta'][:6]==v['meta'][:6] and w['meta'][7:12]==v['meta'][7:12],'module metadata changed: '+p)
 return new
def cert_in_image(der,kernel,map_bytes):
 # ARM64 uncompressed Image starts at _text. Restrict exact DER search to
 # the built-in system certificate list, rather than accepting arbitrary bytes.
 symbols={}
 for line in map_bytes.decode().splitlines():
  fields=line.split()
  if len(fields)==3 and fields[2] in ('_text','system_certificate_list','system_certificate_list_size'):
   require(fields[2] not in symbols,'ambiguous certificate-list symbol')
   symbols[fields[2]]=int(fields[0],16)
 require(len(symbols)==3,'system certificate list symbols unavailable')
 first=symbols['system_certificate_list']-symbols['_text'];end=symbols['system_certificate_list_size']-symbols['_text']
 require(0<=first<end and end+8<=len(kernel),'invalid built-in certificate list extent')
 size=struct.unpack_from('<Q',kernel,end)[0]
 require(len(der)<=size<=end-first and kernel[first:first+len(der)]==der,'configured public certificate absent from built-in certificate list')
 return {'image_list_offset':first,'image_list_end_offset':first+size,'matching_der_sha256':sha(der),'system_map_sha256':sha(map_bytes),'certificate_list_match':True}
# Recheck both archive identities, module ownership, and baseline signatures.
policy=j(138)
require(policy['security_policy_unchanged'] and sha(sections['generic_ramdisk'])==policy['generic_candidate_sha256'],'prior policy evidence differs')
require(all(not visible[p]['data'].endswith(MARK) for p in module_paths),'FB151 unsigned baseline changed')
old_inventory=j(151,'module-signature-inventory.json')
require(old_inventory['total_modules']==58 and old_inventory['signature_trailers_present']==0 and {x['path'] for x in old_inventory['modules']}==set(module_paths),'FB151 module inventory mismatch')
require(all((p in vendor)!=(p in generic) for p in module_paths),'module path ownership ambiguous across archives')
require({p for p in set(vendor)|set(generic) if p.endswith('.ko')}==set(module_paths),'unexpected extra module outside FB151 inventory')
require(all(stat.S_ISREG(visible[p]['mode']) and visible[p]['nlink']==1 for p in module_paths),'non-regular or hard-linked module')
require(cfg.get('CONFIG_MODULE_SIG_KEY')=='"certs/signing_key.pem"' and cfg.get('CONFIG_SYSTEM_TRUSTED_KEYRING')=='y','nondefault key workflow; manual review required')
hashalg=cfg.get('CONFIG_MODULE_SIG_HASH','').strip('"')
require(hashalg in ('sha1','sha224','sha256','sha384','sha512') and cfg.get('CONFIG_CRYPTO_'+hashalg.upper())=='y','configured signing hash not available as built-in')
key=build/'certs/signing_key.pem';cert=build/'certs/signing_key.x509';signfile=build/'scripts/sign-file'
require(key.is_file() and cert.is_file() and signfile.is_file() and os.access(signfile,os.X_OK),'existing kernel signing credential or sign-file unavailable; no replacement key generated')
require(shutil.which('openssl') is not None,'OpenSSL unavailable')
der=run(['openssl','x509','-inform','DER','-in',cert,'-outform','DER'],'read public certificate')
require(der==cert.read_bytes(),'unexpected certificate format')
cert_proof=cert_in_image(der,sections['kernel'],(build/'System.map').read_bytes())
pem=run(['openssl','x509','-inform','DER','-in',cert,'-outform','PEM'],'convert public certificate')
cert_pub=run(['openssl','x509','-inform','DER','-in',cert,'-pubkey','-noout'],'read public key')
key_pub=run(['openssl','pkey','-in',key,'-passin','pass:','-pubout'],'match existing signing key')
require(key_pub==cert_pub,'private key does not match built-in public certificate')
save('certificate-evidence.json',{**cert_proof,'existing_key_public_match':True,'configured_hash':hashalg,'key_generated':False,'private_key_exported':False,'runtime_keyring_verified':False})
# Sign only copies in a private local temporary directory. A detached CMS
# verification uses the exact pinned certificate, not a system CA lookup.
signed_modules={};report=[]
with tempfile.TemporaryDirectory(prefix='.fb152-sign-',dir=stage) as tmpdir:
 tmp=pathlib.Path(tmpdir);cp=tmp/'public.pem';cp.write_bytes(pem)
 original_file=tmp/'unsigned.ko';signed_file=tmp/'signed.ko';sig_file=tmp/'signature.der'
 for p in module_paths:
  original=visible[p]['data'];original_file.write_bytes(original);signed_file.write_bytes(original)
  run([signfile,hashalg,key,cert,signed_file],'sign '+p)
  signed=signed_file.read_bytes()
  sig_file.write_bytes(split_sig(signed,original))
  run(['openssl','cms','-verify','-binary','-inform','DER','-in',sig_file,'-content',original_file,'-certfile',cp,'-nointern','-noverify','-out',os.devnull],'verify module '+p)
  require(original_file.read_bytes()==original,'unsigned input modified')
  signed_modules[p]=signed
  report.append({'path':p,'archive':'vendor' if p in vendor else 'generic','unsigned_sha256':sha(original),'signed_sha256':sha(signed),'unsigned_bytes':len(original),'signed_bytes':len(signed),'signature_verified_against_pinned_certificate':True,'elf_prefix_exact':True})
save('signed-module-inventory.json',report)
# Preserve every non-module CPIO record, including fstab, init, manifests,
# labels/policy files, ownership and mode. No boot image is generated.
candidates={}
for kind,entries in (('vendor',vendor),('generic',generic)):
 original=sections[kind+'_ramdisk']
 entries2,order,trailer=parse(inflate(original))
 replacements={p:signed_modules[p] for p in module_paths if p in entries}
 candidates[kind]=repack(original,entries2,order,trailer,replacements)
# Detect unexpected baseline mutation before publishing only offline ramdisks.
require((build/'.config').read_bytes()==config and digest(build/'arch/arm64/boot/Image')==prior['image_sha256'] and digest(build/'Module.symvers')==prior['module_symvers_sha256'],'build changed during signing')
for ref in pair['images']:require(digest(pathlib.Path(ref['path']))==ref['sha256'],'original image changed during signing')
require(cert.read_bytes()==der,'public certificate changed during signing')
dest=stage/out.name;require(not dest.exists(),'destination exists')
tmp=pathlib.Path(tempfile.mkdtemp(prefix='.fb152-stage-',dir=stage))
try:
 rows=[]
 for kind,d in candidates.items():
  name=kind+'-ramdisk-native-signed.NOT-FLASHABLE.cpio.gz';p=tmp/name;p.write_bytes(d)
  require(digest(p)==sha(d),'staged ramdisk readback mismatch')
  rows.append({'kind':kind,'path':str(dest/name),'bytes':len(d),'sha256':sha(d),'original_sha256':sha(sections[kind+'_ramdisk']),'module_count':sum(x['archive']==kind for x in report)})
 manifest={'kernel_release':release,'ramdisks':rows,'signed_module_count':len(report),'certificate_der_sha256':sha(der),'all_nonmodule_cpio_records_unchanged':True,'unsigned_elf_prefixes_unchanged':True,'candidate_avb_authenticated':False,'flash_ready':False}
 (tmp/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 (tmp/'NOT-FLASHABLE.txt').write_text('Offline ramdisk inspection only. No boot/vendor_boot images created. AVB device trust and runtime remain unverified.\n')
 tmp.rename(dest)
except BaseException:
 shutil.rmtree(tmp,ignore_errors=True);raise
save('signed-ramdisk-manifest.json',manifest)
summary={'kernel_release':release,'signed_modules':len(report),'cryptographic_signature_checks_pass':len(report)==58,'certificate_matches_existing_image_list':True,'elf_payloads_unchanged':True,'nonmodule_records_unchanged':True,'ramdisks_staged':True,'fstab_and_policy_unchanged':True,'original_images_unchanged':True,'build_config_unchanged':True,'source_changes':0,'build_performed':False,'private_key_exported':False,'device_writes':0,'candidate_avb_authenticated':False,'device_trust_anchor_verified':False,'module_runtime_verified':False,'selinux_runtime_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'blockers':['Candidate AVB trust remains unverified','Bootloader acceptance and first-stage runtime remain unverified'],'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('NATIVE MODULE SIGNATURES OFFLINE VERIFIED; RAMDISKS STAGED; DEVICE TRUST AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB152: signatures={len(report)}/58; ELF and nonmodule records unchanged; ramdisks=2; AVB trust=UNVERIFIED')
print('RAMDISKS: '+str(dest))
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
