#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
umask 077
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB156-STOCK-INSPECTION}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch156-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' >"$OUT/status"
python3 - "$BASE" "$OUT" "$STAGE" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,hmac,struct,re,os,shutil,subprocess,tempfile,time,zipfile,contextlib,collections,bz2,lzma
base,out,stage=map(pathlib.Path,sys.argv[1:]);start=time.monotonic()
stems={139:'vSt0XYit','145.2':'4ZmKnLGK',148:'masIVmNE',149:'xpkKiTWn',153:'IVZwelSS',154:'U4Jhe7Fi',155:'X6uIHbfr'}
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
def varint(buf,pos):
 v=0
 for i in range(10):
  require(pos<len(buf),'truncated protobuf integer')
  x=buf[pos];pos+=1
  require(i<9 or x<=1,'protobuf overflow')
  v|=(x&127)<<(7*i)
  if not x&128:return v,pos
 raise ValueError('protobuf overflow')
def fields(buf):
 pos=0;rows=collections.defaultdict(list)
 while pos<len(buf):
  key,pos=varint(buf,pos);n=key>>3;wire=key&7
  require(n>0,'invalid protobuf tag')
  if wire==0:v,pos=varint(buf,pos)
  elif wire in (1,2,5):
   if wire==2:ln,pos=varint(buf,pos)
   else:ln=8 if wire==1 else 4
   require(ln<=len(buf)-pos,'truncated protobuf field')
   v=buf[pos:pos+ln];pos+=ln
  else:raise ValueError('unsupported protobuf wire type')
  rows[n].append(v)
 return rows
def one(f,n,default=None):
 v=f.get(n,[]);require(len(v)<=1,'duplicate singular protobuf field')
 return v[0] if v else default
def integer(f,n,default=None):
 x=one(f,n,default);require(isinstance(x,int),'missing/invalid protobuf integer');return x
def exact(src,n):
 d=src.read(n);require(len(d)==n,'truncated OTA payload');return d
class StoredPayload:
 def __init__(self,src,offset,size):self.src=src;self.offset=offset;self.size=size;self.pos=0
 def seek(self,at):
  require(0<=at<=self.size,'payload seek out of range');self.pos=at
 def read(self,n):
  n=min(n,self.size-self.pos)
  self.src.seek(self.offset+self.pos);d=self.src.read(n);self.pos+=len(d);return d
@contextlib.contextmanager
def payload_reader(z,src,m):
 require(not m.flag_bits&1,'encrypted OTA payload unsupported')
 if m.compress_type==zipfile.ZIP_STORED:
  # Selectively read stored ZIP data; do not copy the whole payload.
  with z.open(m,'r') as checked:pass
  src.seek(m.header_offset);h=exact(src,30)
  require(h[:4]==b'PK\x03\x04','invalid ZIP local header')
  fl,method=struct.unpack_from('<HH',h,6)
  namesize,extrasize=struct.unpack_from('<HH',h,26)
  require(not fl&1 and method==0 and m.compress_size==m.file_size,'invalid stored payload metadata')
  offset=m.header_offset+30+namesize+extrasize
  src.seek(0,2);require(offset+m.file_size<=src.tell() and offset+m.file_size<=z.start_dir,'payload outside ZIP data')
  yield StoredPayload(src,offset,m.file_size)
 else:
  with z.open(m,'r') as f:yield f
TARGETS={'mi_ext','odm','product','system','system_ext','vendor'}
MAX_OP=256*1024*1024
MAX_PART=8*1024**3
def read_manifest(src,member_size):
 src.seek(0);magic,major,mlen,siglen=struct.unpack('>4sQQI',exact(src,24))
 require(magic==b'CrAU' and major==2,'unsupported OTA payload header')
 require(0<mlen<=32*1024*1024 and siglen<=16*1024*1024 and 24+mlen+siglen<=member_size,'invalid OTA manifest extent')
 raw=exact(src,mlen);manifest=fields(raw);block=integer(manifest,3,4096);minor=integer(manifest,12,0)
 require(512<=block<=65536 and not block&(block-1),'invalid OTA block size')
 parts={}
 for rawp in manifest.get(13,[]):
  p=fields(rawp);name=one(p,1,b'').decode('ascii')
  require(name not in parts,'duplicate OTA partition');parts[name]=p
 return {'major':major,'minor':minor,'block':block,'data_start':24+mlen+siglen,'manifest_sha256':sha(raw),'partitions':parts}
def partinfo(p):
 info=fields(one(p,7,b''));size=integer(info,1);expected=one(info,2)
 require(0<size<=MAX_PART and isinstance(expected,bytes) and len(expected)==32,'missing/invalid whole partition hash')
 return size,expected.hex()
def plan_partition(name,p,block,data_start,member_size):
 size,expected=partinfo(p);require(size%block==0,'partition size not block aligned')
 ops=[];extents=[]
 for raw in p.get(8,[]):
  op=fields(raw);typ=integer(op,1)
  require(typ in (0,1,6,8) and not op.get(4),'unsupported or source-dependent operation in '+name+': '+str(typ))
  dst=[]
  for r in op.get(6,[]):
   e=fields(r);a=integer(e,1)*block;n=integer(e,2)*block
   require(n>0 and a+n<=size,'invalid OTA destination extent');dst.append((a,n));extents.append((a,a+n))
  require(bool(dst),'missing destination extent')
  outsize=sum(n for a,n in dst);require(outsize<=size and (typ==6 or outsize<=MAX_OP),'operation output exceeds safety bound')
  at=integer(op,2,0);n=integer(op,3,0);want=one(op,8,b'')
  require(data_start+at+n<=member_size and n<=MAX_OP,'OTA blob outside payload')
  if typ==6:require(n==0,'ZERO operation has unexpected data')
  else:require(n>0 and isinstance(want,bytes) and len(want)==32,'OTA operation hash missing')
  ops.append((at,n,typ,want,dst,outsize))
 require(bool(ops),'empty partition operation list')
 extents.sort();require(all(a>=prev for (_,prev),(a,_) in zip(extents,extents[1:])),'overlapping destination extents')
 return {'partition':name,'bytes':size,'sha256':expected,'ops':ops,'operation_count':len(ops),'operation_types':dict(collections.Counter(str(x[2]) for x in ops))}
def write_operation(src,handle,op,data_start):
 at,n,typ,want,dst,outsize=op
 if typ==6:return False # new truncated file is zeroed, nonoverlapping extents
 src.seek(data_start+at);raw=exact(src,n)
 require(hashlib.sha256(raw).digest()==want,'OTA operation SHA256 mismatch')
 if typ==0:data=raw
 else:
  dec=bz2.BZ2Decompressor() if typ==1 else lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=256*1024*1024)
  data=dec.decompress(raw,max_length=outsize+1)
  require(dec.eof and not dec.unused_data,'invalid or oversized compressed OTA operation')
 require(len(data)<=outsize,'OTA output exceeds destination')
 data=data.ljust(outsize,b'\0');pos=0
 for a,n1 in dst:handle.seek(a);handle.write(data[pos:pos+n1]);pos+=n1
 return True
# Exact FB155 stock chain and known source from FB145.2.
s=get(155);chain=get(155,'stock-metadata-chain.json');availability=get(155,'stock-payload-availability.json')
require(s['kernel_release']=='6.12.96-taoyao' and s['stock_metadata_chain_pass'] and chain['metadata_signatures_and_delegated_keys_pass'] and set(s['missing_or_ambiguous_payloads'])==TARGETS and not s['flash_ready'],'FB155 baseline differs')
old=get('145.2','source-discovery.json')
source_results=[r for r in old['results'] if r.get('status')=='MATCH']
require(len(source_results)==1 and source_results[0]['member']=='payload.bin:vendor_boot','known OTA source ambiguous')
source=pathlib.Path(source_results[0]['source']);source_stat=source.stat()
require(source.is_file(),'previously verified OTA archive missing')
source_identity=(source_stat.st_dev,source_stat.st_ino,source_stat.st_size,source_stat.st_mtime_ns)
stock_refs=get(155,'stock-recovery-identity.json')
originals={}
for r in stock_refs:
 require(r['identity_status']=='MATCH','FB155 stock reference incomplete')
 p=pathlib.Path(r['path'])
 require(p.is_file() and p.stat().st_size==r['bytes'] and digest(p)==r['expected_sha256'],'stock reference changed: '+r['partition'])
 originals[r['partition']]=p
require(set(originals)=={'boot','vendor_boot','dtbo','vbmeta','vbmeta_system'},'stock reference inventory differs')
requirements={r['partition']:r for r in availability if r['partition'] in TARGETS}
require(set(requirements)==TARGETS and all(r['tag']==1 for r in requirements.values()),'stock hashtree descriptor inventory differs')
with source.open('rb') as raw,zipfile.ZipFile(raw) as z:
 payloads=[m for m in z.infolist() if not m.is_dir() and pathlib.PurePosixPath(m.filename).name=='payload.bin']
 require(len(payloads)==1,'OTA payload absent or ambiguous')
 member=payloads[0]
 with payload_reader(z,raw,member) as reader:
  m=read_manifest(reader,member.file_size)
  require(TARGETS<=set(m['partitions']) and 'vendor_boot' in m['partitions'],'required OTA partitions missing')
  require(partinfo(m['partitions']['vendor_boot'])[1]==source_results[0]['sha256'],'OTA vendor_boot manifest identity differs from FB145.2')
  plans={n:plan_partition(n,m['partitions'][n],m['block'],m['data_start'],member.file_size) for n in sorted(TARGETS)}
  for n,p in plans.items():
   r=requirements[n];require(p['bytes']>=r['tree_offset']+r['tree_bytes'] and p['bytes']>=r['image_bytes'],'OTA partition extent incompatible with stock descriptor: '+n)
  require(sum(p['bytes'] for p in plans.values())<=16*1024**3,'extraction size exceeds safety bound')
  cache=stage/('payload-'+m['manifest_sha256'][:20]);cache.mkdir(exist_ok=True)
  require(cache.is_dir() and not cache.is_symlink(),'invalid stock cache directory')
  metadata={'archive':str(source),'payload_member':member.filename,'zip_stored':member.compress_type==zipfile.ZIP_STORED,'manifest_sha256':m['manifest_sha256'],'major':m['major'],'minor':m['minor'],'block_size':m['block'],'partition_count':len(plans),'total_partition_bytes':sum(p['bytes'] for p in plans.values()),'partition_plans':[{k:v for k,v in p.items() if k!='ops'} for p in plans.values()],'ota_signature_trust_verified':False}
  save('extraction-plan.json',metadata)
  needed={};reused=set()
  for n,p in plans.items():
   f=cache/(n+'.img')
   if f.exists():
    require(f.is_file() and not f.is_symlink() and f.stat().st_size==p['bytes'] and digest(f)==p['sha256'],'existing cache image mismatch; preserved: '+n)
    reused.add(n)
   else:needed[n]=p
  remaining=sum(p['bytes'] for p in needed.values());reserve=512*1024**2
  require(shutil.disk_usage(cache).free>=remaining+reserve,'insufficient WSL space for selective extraction')
  if pathlib.Path('/mnt/d').is_mount():require(shutil.disk_usage('/mnt/d').free>=remaining+reserve,'insufficient D: space for possible WSL VHD growth')
  # Across all six partitions, read attached data in payload offset order.
  # This is efficient even for a compressed ZIP member, without spooling it.
  tasks=sorted((op[0],n,i,op) for n,p in needed.items() for i,op in enumerate(p['ops']) if op[2]!=6)
  done=collections.Counter();tempdir=pathlib.Path(tempfile.mkdtemp(prefix='.fb156-',dir=cache))
  try:
   with contextlib.ExitStack() as stack:
    handles={}
    for n,p in needed.items():
     h=stack.enter_context((tempdir/(n+'.img')).open('wb'));h.truncate(p['bytes']);handles[n]=h
    for _,n,i,op in tasks:
     if write_operation(reader,handles[n],op,m['data_start']):done[n]+=1
   for n,p in needed.items():
    f=tempdir/(n+'.img')
    require(f.stat().st_size==p['bytes'] and digest(f)==p['sha256'],'OTA whole partition SHA256 mismatch: '+n)
    require(done[n]==sum(x[2]!=6 for x in p['ops']),'operation integrity count differs')
    target=cache/(n+'.img')
    require(not target.exists(),'cache destination already exists')
    # Atomic non-overwriting publication; original OTA never changed.
    os.link(f,target);f.unlink()
  finally:shutil.rmtree(tempdir,ignore_errors=True)
  extracted=[{'partition':n,'path':str(cache/(n+'.img')),'bytes':p['bytes'],'sha256':p['sha256'],'whole_partition_hash_pass':True,'operation_count':p['operation_count'],'operation_types':p['operation_types'],'data_operation_hashes_verified_this_run':done[n],'cache_reused':n in reused} for n,p in plans.items()]
newstat=source.stat()
require(source_identity==(newstat.st_dev,newstat.st_ino,newstat.st_size,newstat.st_mtime_ns),'OTA file changed during extraction')
save('extracted-stock-partitions.json',extracted)
(cache/'extraction-manifest.json').write_text(json.dumps({'source':str(source),'manifest_sha256':metadata['manifest_sha256'],'partitions':extracted,'purpose':'Original stock firmware inspection only; not a current-port recovery set.'},indent=2)+'\n')
# Strict full stock-chain verification against existing signed stock VBMeta.
# No verification bypass options, no AVB generation, no device trust inference.
all_images={**originals,**{r['partition']:pathlib.Path(r['path']) for r in extracted}}
toolpath=os.environ.get('TAOYAO_AVBTOOL') or shutil.which('avbtool') or shutil.which('avbtool.py')
full={'attempted':False,'pass':False,'tool_available':bool(toolpath)}
if toolpath:
 tool=[toolpath] if os.access(toolpath,os.X_OK) else [sys.executable,toolpath]
 with tempfile.TemporaryDirectory(prefix='.fb156-avb-',dir=stage) as td:
  t=pathlib.Path(td)
  for n,p in all_images.items():(t/(n+'.img')).symlink_to(p.resolve())
  try:
   full['attempted']=True
   r=subprocess.run(tool+['verify_image','--image',str(t/'vbmeta.img'),'--follow_chain_partitions'],capture_output=True,timeout=600)
   full.update({'pass':r.returncode==0,'returncode':r.returncode,'output':(r.stdout+r.stderr).decode(errors='replace')[-24000:]})
  except (OSError,subprocess.TimeoutExpired):full['error']='avbtool unavailable or exceeded time limit'
save('stock-full-avbtool.json',full)
# Discover local possible port backup sets without reading private device data.
# Names/paths alone cannot verify that any image matches the running Android 16.
roots=[pathlib.Path('/root/TAOYAO/ROM_WORKSPACE'),pathlib.Path('/mnt/d/TAOYAO_ROM'),pathlib.Path('/mnt/d/Downloads')]
roots.extend(pathlib.Path(x) for x in os.environ.get('TAOYAO_PORT_SEARCH_DIRS','').split(':') if x)
candidates=[];archives=[];visited=0;limited=False
for root in dict.fromkeys(roots):
 if not root.is_dir():continue
 for parent,dirs,files in os.walk(root,followlinks=False):
  p=pathlib.Path(parent);depth=len(p.relative_to(root).parts);visited+=1
  dirs[:]=[d for d in dirs if not d.startswith('.') and not re.search(r'(?i)^(?:out|build|stock_taoyao|K17555-fast-batch.*|.*NOT-FLASHABLE.*)$',d)]
  if depth>=5:dirs[:]=[]
  if visited>=2500:limited=True;break
  fs=set(files)
  if {'boot.img','vendor_boot.img'}<=fs:
   names=['boot.img','vendor_boot.img','vbmeta.img','vbmeta_system.img','dtbo.img','super.img']
   candidates.append({'directory':str(p),'files':[{'name':n,'bytes':(p/n).stat().st_size} for n in names if n in fs and (p/n).is_file()],'matches_current_port_verified':False})
  for name in sorted(fs):
   if re.search(r'(?i)(taoyao|hyperos|xiaomi\.eu|garnet|port|zeus|zijin)',name) and name.lower().endswith(('.zip','.tgz','.tar.gz','.7z')) and (p/name).is_file():
    q=p/name
    if q.resolve()==source.resolve():continue
    if len(archives)<100:archives.append({'path':str(q),'bytes':q.stat().st_size,'matches_current_port_verified':False})
 if limited:break
save('port-recovery-discovery.json',{'roots':[str(x) for x in roots],'directories_visited':visited,'scan_limit_reached':limited,'image_pair_candidates':candidates,'archive_candidates':archives,'current_os_reported':'Android 16 / 5.4.289-qgki-gf964fded9936','exact_current_port_recovery_verified':False,'note':'Discovery only. No candidate is assumed to match current partitions. No device or user data read.'})
summary={'kernel_release':'6.12.96-taoyao','stock_metadata_chain_pass_from_fb155':True,'stock_partitions_extracted':len(extracted),'stock_partition_hashes_pass':all(x['whole_partition_hash_pass'] for x in extracted),'cache_reused_count':len(reused),'total_stock_partition_bytes':sum(x['bytes'] for x in extracted),'stock_full_avb_payload_chain_pass':full['pass'],'stock_full_avb_verification_attempted':full['attempted'],'port_image_pair_candidates':len(candidates),'port_archive_candidates':len(archives),'current_port_recovery_verified':False,'device_root_of_trust_verified':False,'candidate_avb_authenticated':False,'candidate_runtime_verified':False,'flash_ready':False,'device_writes':0,'build_performed':False,'security_policy_changes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('STOCK FULL AVB CHAIN PASS' if full['pass'] else 'STOCK PAYLOADS EXTRACTED; FULL AVB CHECK INCOMPLETE')+'; CURRENT PORT RECOVERY AND CANDIDATE TRUST UNVERIFIED; NOT FLASHABLE\n')
print(f"FB156: stock_partitions={len(extracted)}/6; OTA partition hashes PASS; stock_full_AVB={full['pass']}; port_candidates={len(candidates)} pairs/{len(archives)} archives; candidate_AVB=UNVERIFIED")
print('STOCK INSPECTION: '+str(cache))
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
