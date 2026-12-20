#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB153-NOT-FLASHABLE}
umask 077
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch153-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$BUILD" "$OUT" "$STAGE" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,struct,subprocess,tempfile,shutil,os
base,build,out,stage=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',133:'4AiAZSE1',138:'2OceJxcq',147:'ISkcKAPU',148:'masIVmNE',149:'xpkKiTWn',151:'EW8fvwVd',152:'oakLBq4o'}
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
# Offline integration of already signed native modules.
# No AVB signing, policy changes, bootloader operations or device access.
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
 require(r.returncode==0,what+' failed')
 return r.stdout
def split_sig(signed,original):
 require(signed.endswith(MARK) and len(signed)>len(MARK)+12,'missing module signature trailer')
 trailer_end=len(signed)-len(MARK);header=signed[trailer_end-12:trailer_end]
 algo,hashid,kind,signer,keyid,pad0,pad1,pad2,siglen=struct.unpack('>8BI',header)
 require(kind==2 and signer==keyid==pad0==pad1==pad2==0 and siglen>0,'unexpected module signature format')
 start=trailer_end-12-siglen
 require(start==len(original) and signed[:start]==original,'signed ELF prefix differs')
 return signed[start:trailer_end-12]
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
def verify_cpio_delta(original,new,module_set,inventory):
 old_entries,old_order,old_trailer=parse(inflate(original))
 new_entries,new_order,new_trailer=parse(inflate(new))
 require(old_order==new_order and old_trailer==new_trailer and set(old_entries)==set(new_entries),'CPIO inventory, order or trailer changed')
 require({p for p in old_entries if p.endswith('.ko')}==module_set,'unexpected module inventory')
 for p,o in old_entries.items():
  n=new_entries[p]
  if p not in module_set:
   require(n['record']==o['record'],'nonmodule CPIO record changed: '+p)
  else:
   r=inventory[p]
   require(stat.S_ISREG(o['mode']) and o['nlink']==1 and n['meta'][:6]==o['meta'][:6] and n['meta'][7:12]==o['meta'][7:12],'module metadata changed: '+p)
   require(len(o['data'])==r['unsigned_bytes'] and sha(o['data'])==r['unsigned_sha256'] and len(n['data'])==r['signed_bytes'] and sha(n['data'])==r['signed_sha256'],'module identity differs: '+p)
   split_sig(n['data'],o['data'])
 return new_entries
def padded(data):
 return data+b'\0'*(pad(len(data),4096)-len(data))
def make_vendor(old_page,ramdisk,dtb):
 require(len(old_page)==4096 and old_page[:8]==b'VNDRBOOT' and u32(old_page,8)==3 and u32(old_page,12)==4096 and u32(old_page,2096)==2112,'invalid vendor_boot v3 template')
 require(len(ramdisk)>0 and len(dtb)==u32(old_page,2100),'invalid vendor components')
 require(not any(old_page[2112:]),'unexpected vendor header padding')
 new_page=bytearray(old_page)
 struct.pack_into('<I',new_page,24,len(ramdisk))
 require(all(a==b for i,(a,b) in enumerate(zip(old_page,new_page)) if i not in range(24,28)),'unrelated header byte change')
 return bytes(new_page)+padded(ramdisk)+padded(dtb)
def verify_vendor(data,old_page,ramdisk,dtb):
 require(len(data)>=4096 and data[:4096]==make_vendor(old_page,ramdisk,dtb)[:4096],'vendor header roundtrip failed')
 rsize=u32(data,24);dsize=u32(data,2100);doff=4096+pad(rsize,4096)
 require(rsize==len(ramdisk) and dsize==len(dtb) and len(data)==doff+pad(dsize,4096),'vendor image extent mismatch')
 require(data[4096:4096+rsize]==ramdisk and data[doff:doff+dsize]==dtb,'vendor component readback differs')
 require(not any(data[4096+rsize:doff]) and not any(data[doff+dsize:]),'nonzero vendor image padding')
 return [{'component':'vendor_ramdisk','offset':4096,'bytes':rsize,'sha256':sha(ramdisk)},{'component':'experimental_merged_dtb','offset':doff,'bytes':dsize,'sha256':sha(dtb)}]
# FB152 results and signed artifacts must exactly match their verified manifests.
s152=j(152);m152=j(152,'signed-ramdisk-manifest.json');e152=j(152,'certificate-evidence.json')
require(s152['kernel_release']==m152['kernel_release']==release and s152['signed_modules']==m152['signed_module_count']==58 and s152['cryptographic_signature_checks_pass'] and s152['certificate_matches_existing_image_list'] and s152['ramdisks_staged'] and s152['fstab_and_policy_unchanged'] and s152['original_images_unchanged'] and s152['build_config_unchanged'] and not s152['flash_ready'],'FB152 verification incomplete')
require(s152['elf_payloads_unchanged'] and s152['nonmodule_records_unchanged'] and m152['all_nonmodule_cpio_records_unchanged'] and m152['unsigned_elf_prefixes_unchanged'],'FB152 preservation evidence differs')
require(e152['certificate_list_match'] and e152['existing_key_public_match'] and not e152['key_generated'],'FB152 certificate mismatch')
rows=j(152,'signed-module-inventory.json');inventory={r['path']:r for r in rows}
require(len(rows)==len(inventory)==58 and set(inventory)==set(module_paths) and all(r['signature_verified_against_pinned_certificate'] and r['elf_prefix_exact'] for r in rows),'FB152 signed module inventory incomplete')
require(all(r['archive']=='vendor' for r in rows),'unexpected module archive ownership')
ramdisks={r['kind']:r for r in m152['ramdisks']}
require(len(m152['ramdisks'])==2 and set(ramdisks)=={'generic','vendor'} and ramdisks['generic']['module_count']==0 and ramdisks['vendor']['module_count']==58,'FB152 ramdisk inventory mismatch')
signed={}
for kind,r in ramdisks.items():
 p=pathlib.Path(r['path'])
 require(p.name==kind+'-ramdisk-native-signed.NOT-FLASHABLE.cpio.gz' and p.stat().st_size==r['bytes'] and 0<r['bytes']<=MAX,'unexpected signed ramdisk path or extent')
 signed[kind]=p.read_bytes()
 require(sha(signed[kind])==r['sha256'] and sha(sections[kind+'_ramdisk'])==r['original_sha256'],'FB152 ramdisk hash mismatch')
require(signed['generic']==sections['generic_ramdisk'],'generic ramdisk unexpectedly changed')
require(all((p in vendor) and (p not in generic) for p in module_paths),'old module archive ownership differs')
signed_vendor=verify_cpio_delta(sections['vendor_ramdisk'],signed['vendor'],set(module_paths),inventory)
# Reverify signatures from the actual integrated archive against public cert only;
# no private key, signing tool, enrollment or key replacement is used.
cert=build/'certs/signing_key.x509'
der=cert.read_bytes()
require(sha(der)==e152['matching_der_sha256']==m152['certificate_der_sha256'],'public certificate changed')
cert_proof=cert_in_image(der,sections['kernel'],(build/'System.map').read_bytes())
require(cert_proof['system_map_sha256']==e152['system_map_sha256'] and cert_proof['image_list_offset']==e152['image_list_offset'] and cert_proof['image_list_end_offset']==e152['image_list_end_offset'],'certificate evidence differs from FB152')
pem=run(['openssl','x509','-inform','DER','-in',cert,'-outform','PEM'],'read public certificate')
with tempfile.TemporaryDirectory(prefix='.fb153-verify-',dir=stage) as t:
 tmp=pathlib.Path(t);cp=tmp/'public.pem';cp.write_bytes(pem)
 original_file=tmp/'unsigned.ko';sig_file=tmp/'signature.der'
 for p in module_paths:
  original=vendor[p]['data'];new=signed_vendor[p]['data']
  original_file.write_bytes(original);sig_file.write_bytes(split_sig(new,original))
  run(['openssl','cms','-verify','-binary','-inform','DER','-in',sig_file,'-content',original_file,'-certfile',cp,'-nointern','-noverify','-out',os.devnull],'verify integrated module '+p)
# Old dependency manifests and fstab/SELinux records are byte-identical.
signed_visible={**signed_vendor,**generic}
signed_records=[{**r,'sha256':inventory[mp+'/'+r['file']]['signed_sha256']} for r in records]
new_load,new_deps,new_soft=check_manifest(signed_visible,mp,signed_records,release)
require(new_load==load and new_deps==deps and new_soft==soft,'manifest dependency/order changed')
for p,r in paths.items():require(sha(signed_visible[p]['data'])==r['verified_stock_sha256'],'effective stock fstab changed')
# Preserve boot unchanged and build only a new offline vendor_boot v3 from
# the already validated template. The only header field change is ramdisk size.
boot_path=pathlib.Path(images['boot.NOT-FLASHABLE.img']['path'])
vendor_path=pathlib.Path(images['vendor_boot.NOT-FLASHABLE.img']['path'])
old_page=readrange(vendor_path,0,4096)
new_vendor=make_vendor(old_page,signed['vendor'],native)
components=verify_vendor(new_vendor,old_page,signed['vendor'],native)
new_hash=sha(new_vendor)
changed=[i for i in range(4096) if old_page[i]!=new_vendor[i]]
require(set(changed)<=set(range(24,28)),'vendor header policy changed')
# Use prior read-only TAOYAO capacity report, not a new device operation.
caps=j(148,'bootloader-readiness.json')
require(caps['device_product_identity_match'] and caps['properties']['product']=='taoyao' and caps['capacity_complete'],'prior TAOYAO capacity evidence incomplete')
sizes={'boot_a':boot_path.stat().st_size,'boot_b':boot_path.stat().st_size,'vendor_boot_a':len(new_vendor),'vendor_boot_b':len(new_vendor)}
limits={r['partition']:r['reported_partition_bytes'] for r in caps['partition_sizes']}
require(set(limits)==set(sizes) and all(isinstance(limits[k],int) and 0<sizes[k]<=limits[k] for k in sizes),'candidate exceeds prior reported partition size')
capacity=[{'partition':k,'payload_bytes':n,'prior_reported_capacity_bytes':limits[k],'fits':True} for k,n in sizes.items()]
save('capacity-review.json',{'prior_fb148_evidence':True,'historical_bootloader_unlocked':caps['properties'].get('unlocked')=='yes','historical_secure':caps['properties'].get('secure')=='yes','device_requeried':False,'rows':capacity,'bootloader_acceptance_verified':False})
# Input images and build are never modified.
require((build/'.config').read_bytes()==config and digest(build/'arch/arm64/boot/Image')==prior['image_sha256'] and digest(build/'Module.symvers')==prior['module_symvers_sha256'],'build changed during integration')
for ref in pair['images']:require(digest(pathlib.Path(ref['path']))==ref['sha256'],'source image changed during integration')
for r in ramdisks.values():require(digest(pathlib.Path(r['path']))==r['sha256'],'source ramdisk changed during integration')
dest=stage/out.name;require(not dest.exists(),'destination exists')
tmp=pathlib.Path(tempfile.mkdtemp(prefix='.fb153-stage-',dir=stage))
try:
 bp=tmp/'boot.NOT-FLASHABLE.img';vp=tmp/'vendor_boot.NOT-FLASHABLE.img'
 require(shutil.disk_usage(stage).free>=sizes['boot_a']+len(new_vendor)+1024*1024,'insufficient staging space')
 shutil.copyfile(boot_path,bp);vp.write_bytes(new_vendor)
 require(digest(bp)==images[bp.name]['sha256'] and digest(vp)==new_hash,'staged image readback differs')
 require(not footer(bp)['present'] and not footer(vp)['present'],'unexpected AVB footer')
 verify_vendor(vp.read_bytes(),old_page,signed['vendor'],native)
 output_images=[{'path':str(dest/bp.name),'bytes':bp.stat().st_size,'sha256':digest(bp),'components':validation['boot']['components']},{'path':str(dest/vp.name),'bytes':vp.stat().st_size,'sha256':new_hash,'components':components}]
 manifest={'kernel_release':release,'images':output_images,'boot_unchanged':True,'vendor_header_changed_byte_offsets':changed,'native_dtb_unchanged':True,'native_primary_modules':len(load),'native_recovery_modules':len(recovery),'module_signature_verifications':58,'certificate_der_sha256':sha(der),'nonmodule_records_unchanged':True,'restored_stock_fstab_exact':True,'historical_stock_dtb_index':pair['historical_stock_dtb_index'],'historical_stock_dtbo_index':pair['historical_stock_dtbo_index'],'candidate_payload_fits_prior_reported_capacity':True,'original_images_unchanged':True,'candidate_avb_authenticated':False,'bootloader_acceptance_verified':False,'runtime_verified':False,'flash_ready':False}
 (tmp/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 (tmp/'SHA256SUMS').write_text(''.join(x['sha256']+'  '+pathlib.Path(x['path']).name+'\n' for x in output_images))
 (tmp/'NOT-FLASHABLE.txt').write_text('Offline inspection pair only. Native module signatures verified; AVB device trust and bootloader acceptance remain unverified. No boot or flash attempted.\n')
 tmp.rename(dest)
except BaseException:
 shutil.rmtree(tmp,ignore_errors=True);raise
save('final-signed-pair.json',manifest)
summary={'kernel_release':release,'signed_module_integrations':58,'primary_modules':len(load),'recovery_modules':len(recovery),'cryptographic_signature_checks_pass':True,'unsigned_elf_payloads_unchanged':True,'dependency_manifests_unchanged':True,'nonmodule_records_unchanged':True,'boot_unchanged':True,'vendor_boot_reassembled':True,'native_dtb_unchanged':True,'stock_fstab_exact':True,'original_images_unchanged':True,'build_config_unchanged':True,'candidate_payload_fits_prior_reported_capacity':True,'bootloader_unlocked_historical':caps['properties'].get('unlocked')=='yes','candidate_avb_authenticated':False,'device_trust_anchor_verified':False,'bootloader_acceptance_verified':False,'selinux_runtime_verified':False,'fbe_runtime_verified':False,'runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'security_policy_changes':0,'device_writes':0,'blockers':['Candidate AVB authentication and device trust not established','Firmware acceptance and first-stage runtime remain unverified'],'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('SIGNED MODULE BOOT PAIR OFFLINE VALIDATED; AVB DEVICE TRUST AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB153: signatures=58/58; boot unchanged; vendor_boot={len(new_vendor)} bytes; prior capacity PASS; AVB trust=UNVERIFIED')
print('PAIR: '+str(dest))
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
