#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB149-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch149-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn',141:'OmpvajEo',142:'3ujQXxoY',143:'UAdLALoM',144:'G4teOC6P','145.2':'4ZmKnLGK',146:'4fdisAEr',147:'ISkcKAPU',148:'masIVmNE'}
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
MAX=256*1024*1024
# Final offline AVB audit. No signing, modification of verification
# metadata, device interaction or changes to the bootloader state.
x=j(148);pair=j(148,'final-pair.json');readiness=j(148,'bootloader-readiness.json')
require(x['image_validation_pass'] and x['final_pair_staged'] and x['capacity_complete'] and x['payload_fits_reported_capacity'],'FB148 completed capacity report required')
require(readiness['device_mode']=='FASTBOOT' and readiness['device_product_identity_match'] and readiness['properties']['product']=='taoyao','FB148 device identity incomplete')
require(pair['stock_target']=='TAOYAO' and pair['historical_stock_dtb_index']==7 and pair['historical_stock_dtbo_index']==22,'TAOYAO reference differs')
images={pathlib.Path(y['path']).name:y for y in pair['images']}
require(set(images)=={'boot.NOT-FLASHABLE.img','vendor_boot.NOT-FLASHABLE.img'},'invalid final image inventory')
for y in images.values():
 p=pathlib.Path(y['path']);require(p.stat().st_size==y['bytes'] and digest(p)==y['sha256'],'final image changed: '+str(p))
 require(not footer(p)['present'],'unexpected authentication footer in unsigned fixture')
capacity={r['partition']:r['reported_partition_bytes'] for r in readiness['partition_sizes']}
wanted={'boot_a':images['boot.NOT-FLASHABLE.img']['bytes'],'boot_b':images['boot.NOT-FLASHABLE.img']['bytes'],'vendor_boot_a':images['vendor_boot.NOT-FLASHABLE.img']['bytes'],'vendor_boot_b':images['vendor_boot.NOT-FLASHABLE.img']['bytes']}
require(all(isinstance(capacity.get(k),int) and capacity[k]>=v for k,v in wanted.items()),'FB148 partition size mismatch')
layout=j(139,'boot-packaging-preflight.json');f=j('145.2')
stock_boot=pathlib.Path(layout['boot']['stock_path']);stock_vendor=pathlib.Path(f['recovered_path']);stock_dtbo=stock_boot.parent/'dtbo.img'
stock_vbmeta=[z for z in layout['vbmeta_files'] if pathlib.Path(z['path']).name=='vbmeta.img']
require(len(stock_vbmeta)==1,'missing stock vbmeta')
vbpath=pathlib.Path(stock_vbmeta[0]['path'])
refs=j(148,'final-image-validation.json')['verified_stock_references']
expected_refs={str(z['path']):z['sha256'] for z in refs}
stock={'boot':stock_boot,'vendor_boot':stock_vendor,'dtbo':stock_dtbo}
for p in list(stock.values())+[vbpath]:
 require(str(p) in expected_refs and digest(p)==expected_refs[str(p)],'verified stock reference changed: '+str(p))
# Parse only original AVB metadata for read-only inspection. The identity
# of the embedded public key is recorded; device trust is not inferred.
def inspect_vbmeta(blob):
 require(len(blob)>=256 and blob[:4]==b'AVB0','invalid VBMeta header')
 auth,aux=struct.unpack_from('>QQ',blob,12);algorithm=struct.unpack_from('>I',blob,28)[0]
 ho,hn,so,sn,ko,kn,kmo,kmn,do,dn=struct.unpack_from('>10Q',blob,32)
 require(256+auth+aux<=len(blob) and ho+hn<=auth and so+sn<=auth and ko+kn<=aux and kmo+kmn<=aux and do+dn<=aux,'invalid VBMeta header extents')
 start=256+auth
 key=blob[start+ko:start+ko+kn]
 meta={'algorithm_id':algorithm,'signed_structure_declared':algorithm!=0 and sn>0 and kn>0,'public_key_sha256':sha(key) if key else None,'signature_bytes':sn,'authentication_hash_bytes':hn,'rollback_index':struct.unpack_from('>Q',blob,112)[0],'flags_raw':struct.unpack_from('>I',blob,120)[0],'rollback_index_location':struct.unpack_from('>I',blob,124)[0]}
 pos=start+do;end=pos+dn;hashes={};tags=collections.Counter()
 while pos<end:
  require(pos+16<=end,'truncated AVB descriptor')
  tag,n=struct.unpack_from('>QQ',blob,pos);stop=pos+16+n
  require(n%8==0 and stop<=end,'invalid AVB descriptor extent')
  tags[str(tag)]+=1
  if tag==2:
   require(stop-pos>=132,'truncated AVB hash descriptor')
   size=struct.unpack_from('>Q',blob,pos+16)[0]
   algo=blob[pos+24:pos+56].split(b'\0',1)[0].decode('ascii')
   pn,saltn,digestn=struct.unpack_from('>III',blob,pos+56);at=pos+132
   require(at+pn+saltn+digestn<=stop,'AVB hash descriptor out of bounds')
   name=blob[at:at+pn].decode('ascii')
   if name in stock:
    require(name not in hashes,'duplicate partition hash descriptor')
    salt=blob[at+pn:at+pn+saltn];want=blob[at+pn+saltn:at+pn+saltn+digestn]
    require(algo in ('sha256','sha512') and len(want)==hashlib.new(algo).digest_size and 0<size<=MAX,'unsupported stock hash descriptor')
    hashes[name]=(size,algo,salt,want)
  pos=stop
 meta['descriptor_tag_counts']=dict(tags)
 return meta,hashes
stockmeta,hashes=inspect_vbmeta(vbpath.read_bytes())
require(set(hashes)==set(stock),'stock boot/vendor_boot/dtbo descriptors incomplete')
def check_hash(p,desc):
 size,algo,salt,want=desc
 if p.stat().st_size<size:return 'PAYLOAD_SHORTER_THAN_DESCRIPTOR'
 h=hashlib.new(algo);h.update(salt)
 with p.open('rb') as f:
  n=size
  while n:
   d=f.read(min(n,1024*1024));require(bool(d),'truncated hash input')
   h.update(d);n-=len(d)
 return 'MATCH' if h.digest()==want else 'MISMATCH'
rows=[]
for name,p in stock.items():
 desc=hashes[name];status=check_hash(p,desc)
 require(status=='MATCH','stock AVB payload integrity regression: '+name)
 ft=footer(p);require(ft['present'],'stock AVB footer missing: '+name)
 em,eh=inspect_vbmeta(readrange(p,ft['vbmeta_offset'],ft['vbmeta_bytes']))
 require(name in eh and check_hash(p,eh[name])=='MATCH','stock embedded descriptor mismatch: '+name)
 row={'partition':name,'stock_payload_hash_status':status,'stock_embedded_hash_status':'MATCH','stock_descriptor_image_bytes':desc[0],'stock_descriptor_algorithm':desc[1],'embedded_vbmeta':em}
 if name in ('boot','vendor_boot'):
  ref=images[name+'.NOT-FLASHABLE.img'];cand=pathlib.Path(ref['path'])
  row.update(candidate_payload_bytes=cand.stat().st_size,candidate_matches_stock_descriptor=check_hash(cand,desc),candidate_authentication_footer_present=False,candidate_authentication_verified=False)
 rows.append(row)
# Run the standard AVB verifier only against a temporary set of unmodified
# original stock images. Symlinks select the recovered vendor_boot rather
# than the invalid former copy. Do not copy or rewrite any partition.
toolpath=os.environ.get('TAOYAO_AVBTOOL') or shutil.which('avbtool') or shutil.which('avbtool.py')
tool=None
if toolpath and pathlib.Path(toolpath).is_file():
 tool=[toolpath] if os.access(toolpath,os.X_OK) else [sys.executable,toolpath]
checks={'tool_available':bool(tool),'stock_chain_verify_attempted':False,'stock_chain_tool_pass':False,'trust_anchor_independently_verified':False}
if tool:
 with tempfile.TemporaryDirectory(prefix='fb149-stock-verify-',dir=stage) as td:
  t=pathlib.Path(td)
  # Reuse existing stock image paths, including all original partitions
  # required by avbtool if present. No chain traversal flag is requested.
  for p in stock_boot.parent.glob('*.img'):
   if p.is_file(): (t/p.name).symlink_to(p.resolve())
  for name,p in {**stock,'vbmeta':vbpath}.items():
   q=t/(name+'.img')
   if q.is_symlink():q.unlink()
   q.symlink_to(p.resolve())
  try:
   rr=subprocess.run(tool+['info_image','--image',str(t/'vbmeta.img')],capture_output=True,timeout=15)
   checks['stock_vbmeta_info']={'returncode':rr.returncode,'output':(rr.stdout+rr.stderr).decode(errors='replace')[-16000:]}
  except (OSError,subprocess.TimeoutExpired) as ex:checks['stock_vbmeta_info']={'error':str(ex)}
  try:
   checks['stock_chain_verify_attempted']=True
   rr=subprocess.run(tool+['verify_image','--image',str(t/'vbmeta.img')],capture_output=True,timeout=45)
   checks['stock_chain_tool_pass']=rr.returncode==0
   checks['stock_chain_verify']={'returncode':rr.returncode,'output':(rr.stdout+rr.stderr).decode(errors='replace')[-6000:]}
  except (OSError,subprocess.TimeoutExpired) as ex:checks['stock_chain_verify']={'error':str(ex)}
# Verify that the entire audit left all input bytes unchanged.
for p in list(stock.values())+[vbpath]:
 require(digest(p)==expected_refs[str(p)],'stock bytes altered unexpectedly')
for z in images.values():require(digest(pathlib.Path(z['path']))==z['sha256'],'candidate image changed unexpectedly')
save('avb-authentication.json',{'stock_top_level_vbmeta':stockmeta,'stock_payload_hash_checks':rows,'stock_tool_checks':checks,'candidate_trusted_avb_authentication_verified':False,'candidate_authentication_state':'UNSIGNED_OFFLINE_FIXTURE','verification_policy_changed':False,'stock_signature_not_reused_for_candidate':True,'qualification':'Stock payload hash matches and optional avbtool verification are distinct from device trust. Candidate payloads are changed and not authenticated by the original AVB chain.'})
# Offline capacity and compatibility are known; actual loader acceptance,
# DTB/DTBO selection behavior and runtime remain independently unverified.
blockers=['No authenticated candidate AVB chain or verified device-trusted authorization','Bootloader acceptance of the single merged native DTB layout not verified','First-stage/recovery runtime and SELinux permissions not verified']
summary={'kernel_release':pair['kernel_release'],'final_pair_identity_pass':True,'stock_avb_payload_matches':len(rows),'stock_top_level_signature_declared':stockmeta['signed_structure_declared'],'stock_chain_tool_pass':checks['stock_chain_tool_pass'],'device_trust_anchor_verified':False,'candidate_avb_authenticated':False,'partition_capacity_verified':True,'candidate_payload_fits_reported_capacity':True,'stock_target':'TAOYAO','stock_dtbo_index':22,'bootloader_product_identity_verified':True,'bootloader_unlocked_reported':readiness['properties'].get('unlocked')=='yes','bootloader_secure_reported':readiness['properties'].get('secure')=='yes','bootloader_acceptance_verified':False,'runtime_verified':False,'flash_ready':False,'verification_policy_modified':False,'candidate_images_modified':False,'device_writes':0,'build_performed':False,'blockers':blockers,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('FINAL OFFLINE AVB AUDIT COMPLETE; CANDIDATE AUTHENTICATION BLOCKED; NOT FLASHABLE\n')
print(f"FB149: stock payloads={len(rows)}/3; capacity=PASS; stock chain tool={checks['stock_chain_tool_pass']}; candidate AVB=UNAUTHENTICATED; NOT FLASHABLE")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
