#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
umask 077
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch155-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' >"$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,hmac,struct,re,os,shutil,subprocess,tempfile,time
base,out=map(pathlib.Path,sys.argv[1:]);start=time.monotonic()
stems={139:'vSt0XYit','145.2':'4ZmKnLGK',148:'masIVmNE',149:'xpkKiTWn',153:'IVZwelSS',154:'U4Jhe7Fi'}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def get(b,n='summary.json'):
 s=f'K17555-fast-batch{b}-reports-{stems[b]}';p=base/s/n
 if p.is_file():
  require(p.stat().st_size<=8*1024*1024,'oversized report')
  return json.loads(p.read_bytes())
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as f:
  m=f.getmember(s+'/'+n)
  require(m.isfile() and m.size<=8*1024*1024,'invalid report member')
  return json.load(f.extractfile(m))
def save(n,x):(out/n).write_text(json.dumps(x,indent=2)+'\n')
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def validname(n):
 require(re.fullmatch(r'[a-z0-9_]{1,64}',n) is not None,'unsupported partition name')
 return n
# Independently verify stock signed metadata with the existing embedded RSA
# public keys. No signing/private keys/device trust changes or candidate edits.
ALG={1:('sha256',2048),2:('sha256',4096),3:('sha256',8192),4:('sha512',2048),5:('sha512',4096),6:('sha512',8192)}
OID={'sha256':bytes.fromhex('3031300d060960864801650304020105000420'),'sha512':bytes.fromhex('3051300d060960864801650304020305000440')}
def parse_signed(blob):
 require(256<=len(blob)<=4*1024*1024 and blob[:4]==b'AVB0','invalid VBMeta container')
 auth,aux=struct.unpack_from('>QQ',blob,12);algorithm=struct.unpack_from('>I',blob,28)[0]
 require(algorithm in ALG and auth%64==0 and aux%64==0 and 256+auth+aux<=len(blob),'unsupported signed VBMeta layout')
 ho,hn,so,sn,ko,kn,kmo,kmn,do,dn=struct.unpack_from('>10Q',blob,32)
 require(ho+hn<=auth and so+sn<=auth and ko+kn<=aux and kmo+kmn<=aux and do+dn<=aux,'VBMeta ranges invalid')
 start=256+auth;key=blob[start+ko:start+ko+kn]
 algo,bits=ALG[algorithm];width=bits//8
 require(hn==hashlib.new(algo).digest_size and sn==width and kn==8+2*width,'AVB RSA length mismatch')
 nbits,n0inv=struct.unpack_from('>II',key,0)
 n=int.from_bytes(key[8:8+width],'big');rr=int.from_bytes(key[8+width:],'big')
 require(nbits==bits and n.bit_length()==bits and n&1 and n0inv==(-pow(n,-1,2**32))%2**32 and rr==pow(2,2*bits,n),'invalid AVB RSA public key encoding')
 h=hashlib.new(algo,blob[:256]+blob[start:start+aux]).digest()
 require(hmac.compare_digest(h,blob[256+ho:256+ho+hn]),'VBMeta authentication hash mismatch')
 sig=int.from_bytes(blob[256+so:256+so+sn],'big')
 require(0<sig<n,'invalid RSA signature value')
 em=pow(sig,65537,n).to_bytes(width,'big')
 di=OID[algo]+h;expected=b'\0\1'+b'\xff'*(width-len(di)-3)+b'\0'+di
 require(hmac.compare_digest(em,expected),'VBMeta RSA signature mismatch')
 rows=[];pos=start+do;end=pos+dn
 while pos<end:
  require(pos+16<=end,'truncated AVB descriptor')
  tag,length=struct.unpack_from('>QQ',blob,pos);stop=pos+16+length
  require(length%8==0 and stop<=end,'invalid AVB descriptor extent')
  d=blob[pos:stop]
  if tag==4:
   require(len(d)>=92,'truncated chain descriptor')
   rb,pn,kl,flags=struct.unpack_from('>4I',d,16)
   require(rb>0 and pn>0 and kl>0 and 92+pn+kl<=len(d),'chain descriptor range invalid')
   name=validname(d[92:92+pn].decode('ascii'))
   k=d[92+pn:92+pn+kl]
   rows.append({'tag':tag,'partition':name,'rollback_location':rb,'flags':flags,'public_key_sha256':sha(k),'expected_key':k})
  elif tag==2:
   require(len(d)>=132,'truncated hash descriptor')
   size=struct.unpack_from('>Q',d,16)[0]
   pn,sl,dl,flags=struct.unpack_from('>4I',d,56)
   require(132+pn+sl+dl<=len(d) and size>0,'hash descriptor range invalid')
   rows.append({'tag':tag,'partition':validname(d[132:132+pn].decode('ascii')),'image_bytes':size,'flags':flags})
  elif tag==1:
   require(len(d)>=180,'truncated hashtree descriptor')
   size,treeoff,treesize=struct.unpack_from('>3Q',d,20)
   pn,sl,dl,flags=struct.unpack_from('>4I',d,104)
   require(180+pn+sl+dl<=len(d) and size>0,'hashtree descriptor range invalid')
   rows.append({'tag':tag,'partition':validname(d[180:180+pn].decode('ascii')),'image_bytes':size,'tree_offset':treeoff,'tree_bytes':treesize,'flags':flags})
  else:rows.append({'tag':tag})
  pos=stop
 return {'algorithm':f'{algo.upper()}_RSA{bits}','key_sha256':sha(key),'rollback_index':struct.unpack_from('>Q',blob,112)[0],'header_flags':struct.unpack_from('>I',blob,120)[0],'header_rollback_location':struct.unpack_from('>I',blob,124)[0],'signature_verified':True},key,rows
layout=get(139,'boot-packaging-preflight.json');recovered=get('145.2')
prior=get(148,'final-image-validation.json');old=get(149);auth=get(149,'avb-authentication.json')
s153=get(153);pair=get(153,'final-signed-pair.json');current=get(154);device=get(154,'device-current-readiness.json')
require(s153['kernel_release']==current['kernel_release']==pair['kernel_release']=='6.12.96-taoyao' and s153['signed_module_integrations']==58 and current['pair_identity_pass'] and current['current_runtime_baseline_available'] and not current['flash_ready'],'FB153/154 baseline incomplete')
require(old['stock_avb_payload_matches']==3 and recovered['stock_vendor_boot_payload_hash_verified'],'stock payload baseline incomplete')
stockboot=pathlib.Path(layout['boot']['stock_path']);stockvendor=pathlib.Path(recovered['recovered_path'])
stock={'boot':stockboot,'vendor_boot':stockvendor,'dtbo':stockboot.parent/'dtbo.img'}
refs={x['path']:x['sha256'] for x in prior['verified_stock_references']}
vbrefs={pathlib.Path(x['path']).stem:x for x in layout['vbmeta_files']}
require('vbmeta' in vbrefs and 'vbmeta_system' in vbrefs,'FB139 stock chain references absent')
vbfiles={n:pathlib.Path(v['path']) for n,v in vbrefs.items()}
# Reuse previous exact full-image identity and payload verification; do not
# reanalyze the DTBO overlays or rebuild any image.
identities=[]
for n,p in {**stock,**vbfiles}.items():
 expected=vbrefs[n]['sha256'] if n in vbrefs else refs.get(str(p))
 if n=='vbmeta':require(refs.get(str(p))==expected,'root vbmeta provenance differs')
 status='MISSING' if not p.is_file() else 'MATCH' if expected and digest(p)==expected else 'MISMATCH'
 if n in vbrefs and status=='MATCH' and p.stat().st_size!=vbrefs[n]['bytes']:status='MISMATCH'
 identities.append({'partition':n,'path':str(p),'expected_sha256':expected,'bytes':p.stat().st_size if p.is_file() else None,'identity_status':status})
save('stock-recovery-identity.json',identities)
matching={r['partition'] for r in identities if r['identity_status']=='MATCH'}
require(set(stock)|{'vbmeta'}<=matching,'stock recovery reference missing or changed; see stock-recovery-identity.json')
# Traverse only exact known stock metadata files; check each child key bytes
# against the signed parent descriptor and record its delegated rollback index.
nodes={};edges=[];payloads={};unknown_tags=set();rollback_locations={0};pending=[('vbmeta',None,None)]
metadata_complete=True
while pending:
 name,expected_key,edge=pending.pop(0)
 if name in nodes:
  metadata_complete=False
  if edge is not None:edge['status']='DUPLICATE_OR_CYCLE'
  continue
 if name not in matching or name not in vbfiles:
  metadata_complete=False
  if edge is not None:edge['status']='MISSING_OR_UNVERIFIED_CHILD'
  continue
 try:
  info,key,descr=parse_signed(vbfiles[name].read_bytes())
  if expected_key is not None:require(hmac.compare_digest(key,expected_key),'child signing key differs from signed parent descriptor')
  if name=='vbmeta':require(info['key_sha256']==auth['stock_top_level_vbmeta']['public_key_sha256'],'root key differs from FB149')
 except (ValueError,UnicodeError,struct.error) as exc:
  metadata_complete=False
  if edge is not None:edge['status']='FAILED'
  nodes[name]={'signature_verified':False,'error':str(exc)}
  continue
 nodes[name]=dict(info,path=str(vbfiles[name]),sha256=vbrefs[name]['sha256'])
 if edge is not None:edge.update(status='MATCH',child_signature_verified=True,child_rollback_index=info['rollback_index'])
 for r in descr:
  tag=r['tag']
  if tag==4:
   child=r['partition'];loc=r['rollback_location']
   e={'parent':name,'child':child,'rollback_location':loc,'expected_key_sha256':r['public_key_sha256'],'descriptor_flags':r['flags'],'status':'PENDING'}
   edges.append(e)
   if loc in rollback_locations:
    e['status']='DUPLICATE_ROLLBACK_LOCATION';metadata_complete=False;continue
   rollback_locations.add(loc)
   pending.append((child,r['expected_key'],e))
  elif tag in (1,2):
   p=r['partition']
   if p in payloads:metadata_complete=False
   else:payloads[p]={**r,'metadata_partition':name}
  elif tag not in (0,3):unknown_tags.add(tag)
metadata_complete=bool(metadata_complete and nodes and all(r.get('signature_verified') for r in nodes.values()) and all(e['status']=='MATCH' for e in edges) and not unknown_tags)
save('stock-metadata-chain.json',{'nodes':nodes,'chain_edges':edges,'metadata_signatures_and_delegated_keys_pass':metadata_complete,'unknown_descriptor_tags':sorted(unknown_tags),'device_root_of_trust_verified':False,'actual_device_rollback_counters_verified':False,'note':'Signed metadata consistency under the embedded stock key is not device-trust or full payload verification.'})
# Full AVB verification is separate. Use only already-extracted original
# partition images, or explicitly provided stock directories. Never extract
# the whole OTA or accept a zeroed hashtree to make verification pass.
dirs=[stockboot.parent]
for s in os.environ.get('TAOYAO_STOCK_PARTITION_DIRS','').split(':'):
 if s:dirs.append(pathlib.Path(s))
available={**stock,**{n:vbfiles[n] for n in nodes if n in matching}}
review=[]
for name,r in sorted(payloads.items()):
 if name in stock:
  row={**r,'availability':'PINNED_STOCK_REFERENCE','path':str(stock[name]),'prior_payload_hash_pass':True}
 else:
  found=list(dict.fromkeys((d/(name+'.img')).resolve() for d in dirs if (d/(name+'.img')).is_file()))
  if len(found)==1:
   available[name]=found[0];row={**r,'availability':'AVAILABLE_UNVERIFIED','path':str(found[0]),'file_bytes':found[0].stat().st_size}
  else:row={**r,'availability':'MISSING' if not found else 'AMBIGUOUS','candidate_count':len(found)}
 review.append(row)
save('stock-payload-availability.json',review)
complete=metadata_complete and bool(payloads) and all(n in available for n in payloads)
toolpath=os.environ.get('TAOYAO_AVBTOOL') or shutil.which('avbtool') or shutil.which('avbtool.py')
full={'attempted':False,'pass':False,'all_required_images_available':complete,'tool_available':bool(toolpath)}
if complete and toolpath:
 tool=[toolpath] if os.access(toolpath,os.X_OK) else [sys.executable,toolpath]
 with tempfile.TemporaryDirectory(prefix='fb155-stock-only-') as td:
  t=pathlib.Path(td)
  for n,p in available.items():(t/(n+'.img')).symlink_to(p.resolve())
  try:
   full['attempted']=True
   result=subprocess.run(tool+['verify_image','--image',str(t/'vbmeta.img'),'--follow_chain_partitions'],capture_output=True,timeout=240)
   full.update({'pass':result.returncode==0,'returncode':result.returncode,'output':(result.stdout+result.stderr).decode(errors='replace')[-16000:]})
  except (OSError,subprocess.TimeoutExpired):full['error']='avbtool unavailable or verification exceeded time limit'
save('stock-full-avbtool.json',full)
# Check physical stock file sizes versus already-observed A/B capacities.
caps=get(148,'bootloader-readiness.json');limits={r['partition']:r['reported_partition_bytes'] for r in caps['partition_sizes']}
restore_sizes=[]
for n in ('boot','vendor_boot'):
 for slot in ('a','b'):
  k=n+'_'+slot;sz=stock[n].stat().st_size
  restore_sizes.append({'partition':k,'stock_image_bytes':sz,'historical_capacity_bytes':limits.get(k),'fits':isinstance(limits.get(k),int) and sz<=limits[k]})
ota=get('145.2','source-discovery.json')
sources=[r['source'] for r in ota['results'] if r.get('status')=='MATCH']
ota_paths=[{'path':p,'present':pathlib.Path(p).is_file()} for p in sources]
current_release=device['properties'].get('ro.build.version.release')
save('recovery-readiness.json',{'stock_reference_files_identity_pass':set(stock)|{'vbmeta'}<=matching,'stock_boot_pair_capacity_pass':all(x['fits'] for x in restore_sizes),'capacity_from_fb148_not_requeried':restore_sizes,'original_ota_source_presence':ota_paths,'current_android_reported':current_release,'current_os_kernel':current.get('current_os_kernel'),'exact_current_port_recovery_images_verified':False,'stock_images_proven_compatible_with_current_port':False,'device_rollback_compatibility_verified':False,'stock_full_avb_payload_chain_pass':full['pass'],'recovery_execution_verified':False,'note':'Original stock firmware recovery references are not a verified rollback set for the currently installed Android 16 port. No recovery or flash action performed.'})
summary={'kernel_release':pair['kernel_release'],'stock_metadata_chain_pass':metadata_complete,'stock_signed_vbmeta_nodes_verified':sum(bool(x.get('signature_verified')) for x in nodes.values()),'stock_delegated_key_links_verified':sum(e['status']=='MATCH' for e in edges),'stock_boot_and_vendor_boot_identity_pass':True,'stock_payload_chain_avbtool_pass':full['pass'],'full_payload_verification_attempted':full['attempted'],'missing_or_ambiguous_payloads':[r['partition'] for r in review if r['availability'] in ('MISSING','AMBIGUOUS')],'stock_boot_pair_capacity_pass':all(x['fits'] for x in restore_sizes),'current_port_recovery_verified':False,'device_root_of_trust_verified':False,'device_rollback_counters_verified':False,'candidate_avb_authenticated':False,'candidate_runtime_verified':False,'flash_ready':False,'device_writes':0,'build_performed':False,'security_policy_changes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('STOCK METADATA CHAIN PASS' if metadata_complete else 'STOCK METADATA CHAIN INCOMPLETE')+'; DEVICE TRUST AND CANDIDATE RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB155: stock_metadata={metadata_complete}; signed_nodes={summary['stock_signed_vbmeta_nodes_verified']}; delegated_links={summary['stock_delegated_key_links_verified']}; full_stock_payload_chain={full['pass']}; current_port_recovery=UNVERIFIED; candidate_AVB=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
