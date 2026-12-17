#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB144-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch144-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn',141:'OmpvajEo',142:'3ujQXxoY',143:'UAdLALoM'}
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
a,b,c,d,e,f=(j(i) for i in (101,139,140,141,142,143))
require(len({x['kernel_release'] for x in (a,b,c,d,e,f)})==1,'release mismatch')
require(f['image_validation_pass'] and f['stock_overlay_comparison_complete'] and f['stock22_exact_historical'] and f['stock23_replay_pass'],'FB143 baseline not closed')
review=j(143,'stock-dtbo-22-23.json')
require(review['base_index']==7 and review['entries'][0]['index']==22 and review['entries'][1]['index']==23,'historical board mapping differs')
require(review['root_properties']['22']['model'][0].startswith('taoyao based ') and review['root_properties']['23']['model'][0].startswith('zijin based '),'unexpected stock overlay models')
layout=j(139,'boot-packaging-preflight.json');stockdir=pathlib.Path(layout['vendor_boot']['stock_path']).parent
stockpaths=[pathlib.Path(layout[n]['stock_path']) for n in ('boot','vendor_boot')]
for p in stockpaths:require(digest(p)==e['stock_images_sha256'][str(p)],'stock image changed: '+str(p))
dtbo=stockdir/'dtbo.img';inv=j(140,'stock-dtbo-review.json')
require(digest(dtbo)==inv['sha256'],'stock DTBO hash changed')
magic,total,hs,es,count,off,page,version=struct.unpack('>8I',readrange(dtbo,0,32))
require(magic==0xd7b7ab1e and 32<=hs<=total<=dtbo.stat().st_size and 32<=es<=4096 and 24<=count<=4096 and off>=hs and off+es*count<=total,'invalid DTBO table')
def entry(i):
 row=readrange(dtbo,off+i*es,es)
 n,at,idv,rev,*custom=struct.unpack_from('>8I',row)
 require(0<n<=24*1024*1024 and at>=off+es*count and at+n<=total,'invalid overlay extent')
 data=readrange(dtbo,at,n);ref=inv['entries'][i]
 require(ref['index']==i and ref['sha256']==sha(data) and ref['bytes']==n and ref['id']==hex(idv) and ref['rev']==hex(rev) and ref['custom']==list(map(hex,custom)),'overlay inventory mismatch')
 return data
stock22=entry(22);stock23=entry(23)
require(sha(stock22)==sha(get(90,'stock-overlay.dtbo')) and sha(stock22)==review['entries'][0]['sha256'] and sha(stock23)==review['entries'][1]['sha256'],'stock overlay provenance differs')
baseblob=get(97,'base.dtb');overlay=get(97,'overlay.dtbo');merged=get(97,'merged.NOT-FLASHABLE.dtb')
historical_base=get(90,'stock-base.dtb');historical_merged=get(90,'stock-merged.dtb')
board=j(140,'dtb-board-selection-review.json');prior=j(141,'overlay-applicability.json')
require(sha(historical_base)==board['historical_stock_reference_sha256'] and sha(merged)==board['native_sha256'] and sha(merged)==prior['native_already_merged_sha256'] and sha(overlay)==prior['native_overlay_sha256'],'native overlay provenance differs')
keys=('model','compatible','qcom,msm-id','qcom,board-id','qcom,pmic-id','qcom,pmic-id-size','qcom,platform-id','qcom,soc-id','qcom,sku-id')
def root(blob):return {k:v for k,v in nodes(blob)['/'].items() if k in keys}
require(root(overlay)==root(stock22) and root(overlay)!=root(stock23),'native overlay selection metadata mismatch')
require(root(baseblob)==root(historical_base) and root(merged)==root(historical_merged),'native base/merged root metadata mismatch')
# FB141 verified the byte-exact replay; reuse it, matching hashes to actual
# compiled artifacts rather than repeating DT compilation.
native_replay=[x for x in prior['offline_replays'] if x['pair']=='native']
require(len(native_replay)==1 and native_replay[0]['exact_reproduction'] and native_replay[0]['sha256']==sha(merged),'prior replay mismatch')
images={pathlib.Path(x['path']).name:x for x in e['images']}
require(set(images)=={'boot.NOT-FLASHABLE.img','vendor_boot.NOT-FLASHABLE.img'},'FB142 image inventory invalid')
for name,r in images.items():
 p=pathlib.Path(r['path']);require(p.stat().st_size==r['bytes'] and digest(p)==r['sha256'],'candidate image changed')
 require(not footer(p)['present'],'unexpected candidate footer')
vp=pathlib.Path(images['vendor_boot.NOT-FLASHABLE.img']['path'])
dtb_component=[x for x in images['vendor_boot.NOT-FLASHABLE.img']['components'] if x['component']=='experimental_merged_dtb']
require(len(dtb_component)==1,'missing native DTB component')
r=dtb_component[0];vh=readrange(vp,0,2112);pg=u32(vh,12)
require(vh[:8]==b'VNDRBOOT' and u32(vh,8)==3 and u32(vh,2096)==2112 and pg==layout['vendor_boot']['page_size'],'invalid candidate vendor header')
require(r['offset']==pad(2112,pg)+pad(u32(vh,24),pg) and r['bytes']==u32(vh,2100),'candidate DTB geometry differs')
require(readrange(vp,r['offset'],r['bytes'])==merged and r['sha256']==sha(merged),'candidate DTB is not exact native merged artifact')
# Stock AVB metadata from FB143 is authoritative for integrity checks. An
# optional avbtool read-only verification adds signature/hash evidence for
# original stock images; it never authenticates the changed candidates.
avbref=j(143,'avb-review.json')
require(avbref['stock_metadata_unchanged'] and not avbref['candidate_authentication_verified'],'FB143 AVB baseline mismatch')
for p,l in zip(stockpaths,['boot','vendor_boot']):
 current=footer(p);old=layout[l]['avb_footer']
 require(current==old or (not current['present'] and not old['present']),'stock AVB footer changed')
for r in layout['vbmeta_files']:
 p=pathlib.Path(r['path']);require(p.stat().st_size==r['bytes'] and digest(p)==r['sha256'] and readrange(p,0,4)==b'AVB0','stock vbmeta identity changed')
# Verify original stock payload hashes against available AVB hash
# descriptors. This is an integrity comparison, not a trusted signature
# or a claim that the candidate is authenticated.
payloads={p.stem:p for p in stockpaths+[dtbo]}
def inspect_hash_descriptors(blob,source):
 require(len(blob)>=256 and blob[:4]==b'AVB0','invalid VBMeta metadata: '+source)
 auth,aux=struct.unpack_from('>QQ',blob,12)
 do,ds=struct.unpack_from('>QQ',blob,96)
 require(256+auth+aux<=len(blob) and do+ds<=aux,'invalid VBMeta descriptor bounds')
 pos=256+auth+do;end=pos+ds;rows=[]
 while pos<end:
  require(pos+16<=end,'truncated AVB descriptor')
  tag,following=struct.unpack_from('>QQ',blob,pos);stop=pos+16+following
  require(stop<=end and following%8==0,'invalid AVB descriptor bounds')
  if tag==2:
   require(stop-pos>=132,'truncated AVB hash descriptor')
   image_size=struct.unpack_from('>Q',blob,pos+16)[0]
   algo=blob[pos+24:pos+56].split(b'\0',1)[0].decode('ascii')
   pn,sn,dn=struct.unpack_from('>III',blob,pos+56)
   start=pos+132
   require(start+pn+sn+dn<=stop,'AVB hash descriptor data out of range')
   name=blob[start:start+pn].decode('ascii')
   if name in payloads:
    salt=blob[start+pn:start+pn+sn];expected=blob[start+pn+sn:start+pn+sn+dn]
    target=payloads[name]
    row={'source':source,'partition':name,'image_bytes':image_size,'algorithm':algo,'status':'UNVERIFIED'}
    if algo in ('sha256','sha512') and dn==hashlib.new(algo).digest_size and 0<image_size<=target.stat().st_size:
     h=hashlib.new(algo);h.update(salt)
     with target.open('rb') as inp:
      remaining=image_size
      while remaining:
       chunk=inp.read(min(remaining,1024*1024))
       require(bool(chunk),'truncated stock partition')
       h.update(chunk);remaining-=len(chunk)
     row['status']='MATCH' if h.digest()==expected else 'MISMATCH'
    rows.append(row)
  pos=stop
 return rows
digest_rows=[]
for p in stockpaths+[dtbo]:
 ft=footer(p)
 if ft['present']:
  digest_rows.extend(inspect_hash_descriptors(readrange(p,ft['vbmeta_offset'],ft['vbmeta_bytes']),p.name+' embedded'))
for r in layout['vbmeta_files']:
 p=pathlib.Path(r['path'])
 digest_rows.extend(inspect_hash_descriptors(readrange(p,0,p.stat().st_size),p.name))
digest_matches={x['partition'] for x in digest_rows if x['status']=='MATCH'}
digest_mismatches=[x for x in digest_rows if x['status']=='MISMATCH']
# Find a pre-existing tool only. No download, installation, signing or
# mutation of vbmeta, bootloader state or verification policy.
tool=None
override=os.environ.get('TAOYAO_AVBTOOL')
candidates=[override,shutil.which('avbtool'),shutil.which('avbtool.py')]
for x in candidates:
 if x and pathlib.Path(x).is_file():
  tool=[x] if os.access(x,os.X_OK) else [sys.executable,x];break
tool_rows=[]
if tool:
 for p in stockpaths+[dtbo]:
  # Verify only original stock images with an AVB footer; standalone vbmeta
  # descriptors can reference other partitions and are not traversed here.
  ft=footer(p)
  if not ft['present']:
   tool_rows.append({'image':p.name,'status':'NO_EMBEDDED_FOOTER'});continue
  try:
   rr=subprocess.run(tool+['verify_image','--image',str(p)],capture_output=True,timeout=60)
   tool_rows.append({'image':p.name,'status':'TOOL_PASS' if rr.returncode==0 else 'TOOL_FAILED','returncode':rr.returncode,'output':(rr.stdout+rr.stderr).decode(errors='replace')[-3000:]})
  except (OSError,subprocess.TimeoutExpired) as ex:tool_rows.append({'image':p.name,'status':'TOOL_UNAVAILABLE_OR_TIMEOUT','error':str(ex)})
# Export the compiled, already-verified native DT artifacts as a separate
# offline bundle. A raw FDT overlay is not an Android DTBO partition image.
dest=stage/out.name;require(not dest.exists(),'staging output exists')
tmp=pathlib.Path(tempfile.mkdtemp(prefix='.fb144-',dir=stage))
try:
 artifacts=[]
 for filename,data in [('taoyao-base.NOT-FLASHABLE.dtb',baseblob),('taoyao-22.NOT-FLASHABLE.dtbo',overlay),('taoyao-merged.NOT-FLASHABLE.dtb',merged)]:
  p=tmp/filename;p.write_bytes(data)
  require(digest(p)==sha(data),'staged DT artifact differs')
  artifacts.append({'path':str(dest/filename),'bytes':len(data),'sha256':sha(data)})
 manifest={'kernel_release':e['kernel_release'],'stock_target':'TAOYAO','historical_stock_dtb_index':7,'historical_stock_dtbo_index':22,'excluded_stock_dtbo_index':23,'excluded_stock_target':'ZIJIN','stock_dtbo22_sha256':sha(stock22),'native_dtbo_sha256':sha(overlay),'native_selector_exact_match_stock22':True,'native_selector_match_stock23':False,'native_replay_verified_in_fb141':True,'candidate_vendor_boot_contains_exact_merged_dtb':True,'candidate_images':list(images.values()),'native_dt_artifacts':artifacts,'overlay_already_merged':True,'android_dtbo_partition_image_created':False,'production_board_selection_verified':False,'qualification':'Offline DT artifact set only. No DTBO partition image is produced. The merged candidate is not intended for additional overlay application. Actual firmware DTB/DTBO selection and runtime remain unverified.'}
 (tmp/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 (tmp/'NOT-FLASHABLE.txt').write_text('Offline artifacts. Do not boot or flash.\nNo verified device selection, AVB authentication, bootloader acceptance or runtime.\n')
 (tmp/'SHA256SUMS').write_text(''.join(x['sha256']+'  '+pathlib.Path(x['path']).name+'\n' for x in artifacts))
 tmp.rename(dest)
except BaseException:
 shutil.rmtree(tmp,ignore_errors=True)
 raise
save('taoyao-dt-integration.json',manifest)
save('avb-validation.json',{'stock_metadata_unchanged':True,'stock_avbtool_available':bool(tool),'stock_avbtool_results':tool_rows,'stock_payload_hash_descriptor_checks':digest_rows,'stock_payload_hash_matches':sorted(digest_matches),'stock_payload_hash_mismatch_count':len(digest_mismatches),'trusted_device_key_verified':False,'candidate_authentication_verified':False,'verification_policy_modified':False,'candidate_images_modified':False,'qualification':'Original-image verification with its embedded key is not proof of device trust. Candidate images remain unsigned/unverified. No AVB modification, signing or enforcement changes.'})
blockers=['Physical board and actual firmware overlay-selection behavior unverified','Actual partition capacity unverified','Candidate AVB authentication and bootloader acceptance unverified','Android first-stage/recovery runtime and SELinux permissions unverified']
if digest_mismatches:blockers.append('Stock AVB payload hash descriptor mismatch; investigate source metadata')
summary={'kernel_release':e['kernel_release'],'taoyao_target_selected_offline':True,'stock_dtbo_index':22,'zijin_dtbo_index_excluded':23,'native_overlay_selector_pass':True,'native_overlay_replay_prior_pass':True,'candidate_vendor_boot_dtb_exact':True,'native_dt_artifacts_staged':True,'stock_avb_metadata_integrity_pass':True,'stock_avb_payload_matches':sorted(digest_matches),'stock_avb_payload_mismatches':len(digest_mismatches),'stock_avbtool_available':bool(tool),'stock_avbtool_pass_count':sum(x['status']=='TOOL_PASS' for x in tool_rows),'candidate_avb_authenticated':False,'physical_board_verified':False,'partition_capacity_verified':False,'runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,'blockers':blockers,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('TAOYAO DTBO 22 OFFLINE INTEGRATION PASS; AVB CANDIDATE AUTHENTICATION UNVERIFIED; NOT FLASHABLE\n')
print(f"FB144: TAOYAO=22; ZIJIN=23 excluded; native DTB exact; stock AVB hash matches={len(digest_matches)}; tool PASS={summary['stock_avbtool_pass_count']}; candidate AVB=UNVERIFIED")
print('ARTIFACTS: '+str(dest))
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
