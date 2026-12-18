#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB145.2-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch145.2-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn',141:'OmpvajEo',142:'3ujQXxoY',143:'UAdLALoM',144:'G4teOC6P',145:'ViXQL3e9','145.1':'0wRm3FaT'}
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
import zipfile,bisect,contextlib
fb139,fb142,fb144=j(139),j(142),j(144)
require(len({x['kernel_release'] for x in (fb139,fb142,fb144)})==1,'release mismatch')
require(fb144['stock_avb_payload_mismatches']>0 and fb144['native_overlay_selector_pass'],'FB144 baseline inconsistent')
layout=j(139,'boot-packaging-preflight.json');old=pathlib.Path(layout['vendor_boot']['stock_path'])
require(digest(old)==fb142['stock_images_sha256'][str(old)],'existing vendor_boot changed since FB142')
vbmeta=[r for r in layout['vbmeta_files'] if pathlib.Path(r['path']).name=='vbmeta.img']
require(len(vbmeta)==1,'ambiguous original vbmeta reference')
vbmeta=vbmeta[0];vbpath=pathlib.Path(vbmeta['path'])
require(digest(vbpath)==vbmeta['sha256'] and vbpath.stat().st_size==vbmeta['bytes'],'original vbmeta changed')
# Read the existing metadata only; never generate or modify AVB descriptors.
def hash_desc(blob,name):
 require(len(blob)>=256 and blob[:4]==b'AVB0','invalid VBMeta header')
 auth,aux=struct.unpack_from('>QQ',blob,12);do,ds=struct.unpack_from('>QQ',blob,96)
 require(256+auth+aux<=len(blob) and do+ds<=aux,'invalid descriptor extent')
 pos=256+auth+do;end=pos+ds;rows=[]
 while pos<end:
  require(pos+16<=end,'truncated descriptor')
  tag,following=struct.unpack_from('>QQ',blob,pos);stop=pos+16+following
  require(stop<=end and following%8==0,'invalid descriptor extent')
  if tag==2:
   require(stop-pos>=132,'truncated hash descriptor')
   size=struct.unpack_from('>Q',blob,pos+16)[0]
   algo=blob[pos+24:pos+56].split(b'\0',1)[0].decode('ascii')
   pn,sn,dn=struct.unpack_from('>III',blob,pos+56);at=pos+132
   require(at+pn+sn+dn<=stop,'invalid descriptor data extent')
   if blob[at:at+pn]==name.encode():
    rows.append((size,algo,blob[at+pn:at+pn+sn],blob[at+pn+sn:at+pn+sn+dn]))
  pos=stop
 require(len(rows)==1,'missing or ambiguous hash descriptor: '+name)
 n,algo,salt,want=rows[0]
 require(0<n<=384*1024*1024 and algo in ('sha256','sha512') and len(want)==hashlib.new(algo).digest_size,'unsupported stock hash descriptor')
 return rows[0]
expected=hash_desc(vbpath.read_bytes(),'vendor_boot')
def embedded(p):
 ft=footer(p);require(ft['present'],'no embedded AVB footer')
 return hash_desc(readrange(p,ft['vbmeta_offset'],ft['vbmeta_bytes']),'vendor_boot'),ft
def payload_matches(p,desc):
 n,algo,salt,want=desc
 if p.stat().st_size<n:return False
 h=hashlib.new(algo);h.update(salt)
 with p.open('rb') as f:
  while n:
   x=f.read(min(n,1024*1024));require(bool(x),'truncated image payload')
   h.update(x);n-=len(x)
 return h.digest()==want
old_embedded,old_footer=embedded(old)
require(old_embedded[0]==expected[0],'embedded and top-level AVB extent mismatch; source metadata must be reviewed')
require(not payload_matches(old,expected) and not payload_matches(old,old_embedded),'stock vendor_boot no longer reproduces FB144 mismatch')
def parse_vendor(p):
 h=readrange(p,0,2112);page=u32(h,12);n=u32(h,24);dt=u32(h,2100)
 require(h[:8]==b'VNDRBOOT' and u32(h,8)==3 and u32(h,2096)==2112,'not vendor_boot v3')
 require(page==4096 and 0<n<=128*1024*1024 and 0<dt<=64*1024*1024,'vendor_boot geometry out of range')
 ro=pad(2112,page);do=ro+pad(n,page);end=do+pad(dt,page)
 require(end<=p.stat().st_size,'truncated vendor_boot payload')
 return {'header_sha256':sha(h),'page_size':page,'ramdisk_bytes':n,'ramdisk_offset':ro,'ramdisk_sha256':sha(readrange(p,ro,n)),
   'dtb_bytes':dt,'dtb_offset':do,'dtb_sha256':sha(readrange(p,do,dt)),'payload_end':end,'file_bytes':p.stat().st_size}
old_geometry=parse_vendor(old)
require(old_geometry['payload_end']==old_footer['original_image_bytes']==expected[0],'baseline AVB extent mismatch')
# Exactly the same existing stock metadata is the expected integrity reference.
# A matching image is not, by itself, proof of trust by the device bootloader.
toolpath=os.environ.get('TAOYAO_AVBTOOL') or shutil.which('avbtool') or shutil.which('avbtool.py')
tool=None
if toolpath and pathlib.Path(toolpath).is_file():
 tool=[toolpath] if os.access(toolpath,os.X_OK) else [sys.executable,toolpath]
MAX_IMAGE=384*1024*1024
MAX_SOURCES=60
# Search local original TAOYAO archives and exact-name copies only. Never
# download, write the stock workspace, read a phone or extract unrelated files.
sources=[];seen=set();scanned=0;truncated=False
def add(p,kind):
 try:p=p.resolve()
 except OSError:return
 if not p.is_file() or p==old or (kind=='image' and not 2112<=p.stat().st_size<=MAX_IMAGE):return
 key=(str(p),kind)
 if key not in seen:seen.add(key);sources.append((p,kind))
def source_type(p):
 n=p.name.lower()
 if n=='rom.part000':return 'parts'
 if n.endswith('.zip'):return 'archive'
 if n.endswith(('.tgz','.tar.gz','.tar','.tar.xz','.tar.zst','.tar.bz2')):return 'archive'
 if n.endswith('.img'):return 'image'
 return None
if not any(os.environ.get(k) for k in ('TAOYAO_VENDOR_BOOT','TAOYAO_ROM_ZIP','TAOYAO_ROM_ARCHIVE','TAOYAO_ROM_PART_DIR','TAOYAO_ROM_ROOT')):
 add(pathlib.Path('/mnt/d/Downloads/miui_TAOYAOGlobal_OS1.0.34.0.ULIMIXM_6f4b2481b8_14.0.zip'),'archive')
for var in ('TAOYAO_VENDOR_BOOT','TAOYAO_ROM_ZIP','TAOYAO_ROM_ARCHIVE'):
 if os.environ.get(var):
  p=pathlib.Path(os.environ[var]);kind=source_type(p)
  if kind:add(p,kind)
if os.environ.get('TAOYAO_ROM_PART_DIR'):add(pathlib.Path(os.environ['TAOYAO_ROM_PART_DIR'])/'rom.part000','parts')
# FB145 stopped in a build tree before reaching the firmware directories.
# Use breadth-first discovery, independently bounded per root. Exclude project
# artifacts by BOTH directory and file name, and prioritize ROM/source folders.
from collections import deque
previous=j('145.1')
require(not previous['stock_vendor_boot_recovered'],'FB145 already recovered the original; no duplicate recovery needed')
explicit_sources={str(p) for p,_ in sources}
roots=[] if explicit_sources else [
 base.parent,
 pathlib.Path('/mnt/d/TAOYAO_ROM'),
 pathlib.Path('/mnt/c/TAOYAO_ROM'),
 old.parent.parent.parent,
 old.parent.parent,
 pathlib.Path('/root/TAOYAO/ROM_WORKSPACE'),
 pathlib.Path('/root/TAOYAO'),
 pathlib.Path('/mnt/d/TAOYAO'),
 pathlib.Path('/root/k9355-uz4tr4pw')]
# An optional alternate project source directory can be named by the owner.
if not explicit_sources and os.environ.get('TAOYAO_ROM_ROOT'):
 roots=[pathlib.Path(os.environ['TAOYAO_ROM_ROOT'])]
devdir=re.compile(r'^(?:K[0-9][0-9.]*([_-].*)?|FB[0-9].*|fast[-_]batch.*|batch[-_]?[0-9].*|kernel(?:[-_].*)?|out(?:[-_].*)?|\.git|\.codex|\.k009-toolchain|obj|node_modules|system|system_ext|product|vendor|vendor_dlkm|odm|userdata|reports?|build(?:[-_].*)?|modules(?:[-_].*)?)$',re.I)
devpath=re.compile(r'NOT[-_]FLASHABLE|GARNET|VERMEER|ZIJIN|donor|fast[-_]batch|K[0-9]+[-.]?[0-9]*.*(?:REPORT|KERNEL|BUILD)',re.I)
preferred=re.compile(r'(?:^|[-_])(?:source|sources|stock|firmware|rom|archive|archives|download|downloads|backup|backups|images|original)(?:[-_]|$)|taoyao|stockrom|fastboot',re.I)
generic_archive=re.compile(r'^(?:rom|stock|firmware|fastboot|original|source-rom)\.(?:zip|tgz|tar(?:\.(?:gz|xz|zst|bz2))?)$',re.I)
manifest_paths=[];root_reports=[];seen_roots=set();seen_dirs=set();rejected=0
for root in roots:
 try:root=root.resolve()
 except OSError:continue
 if root in seen_roots:continue
 seen_roots.add(root)
 if not root.is_dir():
  root_reports.append({'root':str(root),'status':'ABSENT'});continue
 queue=deque([(root,0)]);root_start=time.monotonic();visited=0;limit=False;seen_dirs=set()
 while queue:
  if visited>=1200 or time.monotonic()-root_start>5 or len(sources)>=MAX_SOURCES:limit=True;break
  here,depth=queue.popleft()
  if here in seen_dirs:continue
  seen_dirs.add(here);visited+=1;scanned+=1
  try:
   with os.scandir(here) as it:
    entries=list(it)
  except OSError:continue
  children=[]
  # Scan source filenames in this directory before enqueuing children.
  for ent in entries:
   name=ent.name;p=pathlib.Path(ent.path)
   try:
    if ent.is_dir(follow_symlinks=False):
     if depth<5 and not devdir.fullmatch(name) and not devpath.search(name):
      children.append(p)
     else:rejected+=1
    elif ent.is_file(follow_symlinks=False):
     if devpath.search(name):rejected+=1;continue
     if name.lower()=='source-manifest.json':
      manifest_paths.append(str(p))
      # Its neighboring split members and direct archives are handled by
      # normal filename discovery; no arbitrary manifest paths are followed.
     kind=source_type(p)
     if kind=='parts':add(p,kind)
     elif kind=='archive' and ('taoyao' in name.lower() or generic_archive.fullmatch(name)):add(p,kind)
     elif kind=='image' and re.fullmatch(r'(?:stock[-_]|original[-_])?vendor[-_]boot(?:[-_](?:stock|original|reference|a|b))?\.img',name,re.I):add(p,kind)
   except OSError:continue
  for child in sorted(children,key=lambda x:(not bool(preferred.search(x.name)),x.name.lower())):
   queue.append((child,depth+1))
 root_reports.append({'root':str(root),'directories_visited':visited,'scan_truncated':limit,'status':'SCANNED'})
 truncated|=limit
 if len(sources)>=MAX_SOURCES:break
# Prefer archives over other extracted copies; explicit source stays first.
sources.sort(key=lambda x: (0 if str(x[0]) in explicit_sources else 1,0 if (x[0].parent/'source-manifest.json').is_file() else 1,0 if x[1]=='archive' and x[0].name.lower().endswith('.zip') else 1 if x[1]=='parts' else 2 if x[1]=='image' else 3,str(x[0])))
sources=sources[:MAX_SOURCES]
# A virtual concatenated stream supports raw file splits without joining a
# multi-gigabyte ROM. True split ZIP volumes and unsupported formats stop.
class Parts(io.RawIOBase):
 def __init__(self,paths):
  super().__init__();self.paths=paths;self.ends=[0];self.pos=0;self.fp=None;self.index=None
  for p in paths:self.ends.append(self.ends[-1]+p.stat().st_size)
 def readable(self):return True
 def seekable(self):return True
 def tell(self):return self.pos
 def seek(self,offset,whence=0):
  new=offset if whence==0 else self.pos+offset if whence==1 else self.ends[-1]+offset if whence==2 else -1
  if new<0:raise OSError('invalid split seek')
  self.pos=new;return new
 def readinto(self,b):
  if self.pos>=self.ends[-1]:return 0
  i=bisect.bisect_right(self.ends,self.pos)-1
  if self.index!=i:
   if self.fp:self.fp.close()
   self.fp=self.paths[i].open('rb');self.index=i
  self.fp.seek(self.pos-self.ends[i]);n=self.fp.readinto(memoryview(b)[:min(len(b),self.ends[i+1]-self.pos)])
  self.pos+=n;return n
 def close(self):
  if self.fp:self.fp.close();self.fp=None
  super().close()
def parts(p):
 paths=sorted(x for x in p.parent.iterdir() if re.fullmatch(r'rom\.part[0-9]{3}',x.name) and x.is_file())
 require(len(paths)>=2 and len(paths)<=1000 and [x.name for x in paths]==[f'rom.part{i:03d}' for i in range(len(paths))],'split ROM parts incomplete or unsupported')
 return paths
@contextlib.contextmanager
def archive_stream(p,kind):
 if kind=='parts':
  with io.BufferedReader(Parts(parts(p)),buffer_size=1024*1024) as f:yield f
 else:
  with p.open('rb') as f:yield f
def member_match(name):
 return bool(re.fullmatch(r'vendor_boot(?:_[ab])?\.img',pathlib.PurePosixPath(name).name,re.I))
def copy_member(src,target,n):
 require(2112<=n<=MAX_IMAGE,'candidate size out of range')
 require(shutil.disk_usage(target.parent).free>=n+1024*1024,'insufficient staging space')
 with target.open('wb') as outp:
  remaining=n
  while remaining:
   d=src.read(min(remaining,1024*1024));require(bool(d),'truncated candidate member')
   outp.write(d);remaining-=len(d)
  require(not src.read(1),'candidate member size differs')
# AOSP update_engine payload v2; source-independent operations only.
import bz2,lzma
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
def extract_payload(src,member_size,target):
 src.seek(0);h=exact(src,24)
 magic,major,manifest_len,siglen=struct.unpack('>4sQQI',h)
 require(magic==b'CrAU' and major==2,'unsupported OTA payload header')
 require(0<manifest_len<=32*1024*1024 and siglen<=16*1024*1024 and 24+manifest_len+siglen<=member_size,'invalid OTA manifest extent')
 manifest=fields(exact(src,manifest_len));data_start=24+manifest_len+siglen
 block=integer(manifest,3,4096);minor=integer(manifest,12,0)
 require(512<=block<=65536 and not block&(block-1),'invalid OTA block size')
 parts=[]
 for raw in manifest.get(13,[]):
  p=fields(raw)
  if one(p,1)==b'vendor_boot':parts.append(p)
 require(len(parts)==1,'OTA contains no unique vendor_boot partition')
 p=parts[0];info=fields(one(p,7,b''))
 size=integer(info,1);expected_hash=one(info,2)
 require(2112<=size<=MAX_IMAGE and isinstance(expected_hash,bytes) and len(expected_hash)==32,'missing/invalid whole partition hash')
 require(shutil.disk_usage(target.parent).free>=size+1024*1024,'insufficient staging space')
 ops=[];extents=[]
 for raw in p.get(8,[]):
  op=fields(raw);typ=integer(op,1)
  require(typ in (0,1,6,8),'vendor_boot uses unsupported/source-dependent OTA operation '+str(typ))
  require(not op.get(4),'OTA operation requires prior partition')
  dst=[]
  for r in op.get(6,[]):
   e=fields(r);a=integer(e,1)*block;n=integer(e,2)*block
   require(n>0 and a+n<=size,'invalid OTA destination extent')
   dst.append((a,n));extents.append((a,a+n))
  require(bool(dst),'missing destination extent')
  outsize=sum(n for a,n in dst);require(outsize<=size,'oversized OTA operation')
  at=integer(op,2,0);n=integer(op,3,0);want=one(op,8,b'')
  require(data_start+at+n<=member_size and n<=MAX_IMAGE,'OTA blob outside payload')
  if typ==6:require(n==0,'ZERO operation has unexpected data')
  else:require(n>0 and isinstance(want,bytes) and len(want)==32,'OTA operation hash missing')
  ops.append((at,n,typ,want,dst,outsize))
 require(bool(ops),'no vendor_boot operations')
 extents.sort()
 require(all(a>=prev for (_,prev),(a,_) in zip(extents,extents[1:])),'overlapping destination extents')
 ops.sort(key=lambda x:x[0]);kinds=collections.Counter();verified=0
 with target.open('wb') as f:
  f.truncate(size)
  for at,n,typ,want,dst,outsize in ops:
   kinds[str(typ)]+=1
   if typ==6:continue
   src.seek(data_start+at);raw=exact(src,n)
   require(hashlib.sha256(raw).digest()==want,'OTA operation SHA256 mismatch')
   verified+=1
   if typ==0:data=raw
   else:
    dec=bz2.BZ2Decompressor() if typ==1 else lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=256*1024*1024)
    data=dec.decompress(raw,max_length=outsize+1)
    require(dec.eof and not dec.unused_data,'invalid or oversized compressed OTA operation')
   require(len(data)<=outsize,'OTA output exceeds destination')
   data=data.ljust(outsize,b'\0')
   pos=0
   for a,n1 in dst:
    f.seek(a);f.write(data[pos:pos+n1]);pos+=n1
 require(digest(target)==expected_hash.hex(),'OTA whole vendor_boot SHA256 mismatch')
 return {'payload_version':major,'minor_version':minor,'partition':'vendor_boot','partition_bytes':size,'sha256':expected_hash.hex(),'operations':len(ops),'operation_hashes_verified':verified,'operation_types':dict(kinds),'partition_hash_verified':True,'ota_signature_trust_verified':False}

records=[];winner=None
# Keep candidates in a private staging directory. Never replace originals.
tmp=pathlib.Path(tempfile.mkdtemp(prefix='.fb145.2-',dir=stage))
candidate=tmp/'vendor_boot.img'
def try_image(path,source,member=None):
 global winner
 row={'source':str(source),'member':member}
 try:
  row['sha256']=digest(path);row['geometry']=parse_vendor(path)
  row['top_level_hash_match']=payload_matches(path,expected)
  if not row['top_level_hash_match']:row['status']='PAYLOAD_MISMATCH';return False
  desc,ft=embedded(path)
  row['embedded_descriptor_matches_top_level']=desc==expected
  row['embedded_descriptor_matches_prior']=desc==old_embedded
  row['embedded_payload_hash_match']=payload_matches(path,desc)
  row['prior_embedded_hash_match']=payload_matches(path,old_embedded)
  require(row['embedded_payload_hash_match'] and row['prior_embedded_hash_match'] and row['geometry']['payload_end']==ft['original_image_bytes']==desc[0]==expected[0],'candidate embedded AVB verification failed')
  if tool:
   # Read-only verification; the candidate filename is vendor_boot.img to
   # support avbtool resolving its own partition descriptor.
   try:
    run=subprocess.run(tool+['verify_image','--image',str(path)],capture_output=True,timeout=60)
    row['avbtool']={'returncode':run.returncode,'output':(run.stdout+run.stderr).decode(errors='replace')[-2500:]}
    require(run.returncode==0,'avbtool stock verification failed')
   except subprocess.TimeoutExpired:raise ValueError('avbtool timed out')
  else:row['avbtool']={'status':'UNAVAILABLE'}
  row['status']='MATCH';winner=row;return True
 except (ValueError,OSError) as exc:row['status']='REJECTED';row['error']=str(exc);return False
 finally:records.append(row)
try:
 for p,kind in sources:
  if winner:break
  try:
   if kind=='image':
    with p.open('rb') as f:copy_member(f,candidate,p.stat().st_size)
    try_image(candidate,p)
   else:
    with archive_stream(p,kind) as src:
     if zipfile.is_zipfile(src):
      src.seek(0)
      with zipfile.ZipFile(src) as z:
       matches=[m for m in z.infolist() if not m.is_dir() and member_match(m.filename) and 2112<=m.file_size<=MAX_IMAGE]
       for m in matches[:8]:
        with z.open(m,'r') as inp:copy_member(inp,candidate,m.file_size)
        if try_image(candidate,p,m.filename):break
       if not winner:
        payloads=[m for m in z.infolist() if not m.is_dir() and pathlib.PurePosixPath(m.filename).name=='payload.bin']
        if not payloads:records.append({'source':str(p),'status':'NO_DIRECT_OR_PAYLOAD_MEMBER'})
        elif len(payloads)!=1:records.append({'source':str(p),'status':'AMBIGUOUS_PAYLOAD'})
        else:
         m=payloads[0]
         with payload_reader(z,src,m) as inp:ota=extract_payload(inp,m.file_size,candidate)
         save('payload-extraction.json',{'source':str(p),'member':m.filename,**ota})
         try_image(candidate,p,m.filename+':vendor_boot')
     else:
      src.seek(0);found=False
      with tarfile.open(fileobj=src,mode='r|*') as t:
       for m in t:
        if m.isfile() and member_match(m.name) and 2112<=m.size<=MAX_IMAGE:
         found=True
         with t.extractfile(m) as inp:copy_member(inp,candidate,m.size)
         if try_image(candidate,p,m.name):break
       if not found:records.append({'source':str(p),'status':'NO_DIRECT_VENDOR_BOOT_MEMBER'})
  except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,tarfile.TarError,NotImplementedError) as exc:
   records.append({'source':str(p),'status':'SOURCE_ERROR','error':str(exc)[:400]})
 save('source-discovery.json',{'sources':[{'path':str(p),'kind':kind} for p,kind in sources],'directories_visited':scanned,'scan_truncated':truncated,'roots':root_reports,'source_manifests':sorted(set(manifest_paths)),'development_entries_skipped':rejected,'results':records})
 require(digest(old)==fb142['stock_images_sha256'][str(old)] and digest(vbpath)==vbmeta['sha256'],'baseline files changed during recovery')
 dest=stage/out.name;comparisons=None
 if winner:
  new=winner['geometry'];comparisons={k:{'old':old_geometry[k],'recovered':new[k],'equal':old_geometry[k]==new[k]} for k in old_geometry}
  require(not dest.exists(),'destination exists')
  # Preserve only exact original bytes; separate provenance record and hash.
  (tmp/'SHA256SUMS').write_text(winner['sha256']+'  vendor_boot.img\n')
  (tmp/'provenance.json').write_text(json.dumps({'source':winner,'original_reference':str(vbpath),'stock_payload_hash_verified':True,'trusted_device_key_verified':False,'old_stock_path':str(old),'comparison':comparisons,'flash_ready':False},indent=2)+'\n')
  (tmp/'DO-NOT-FLASH.txt').write_text('Recovered stock source for offline comparison only. No device operation authorized.\n')
  tmp.rename(dest)
 else:shutil.rmtree(tmp,ignore_errors=True)
except BaseException:
 shutil.rmtree(tmp,ignore_errors=True);raise
same_header=bool(winner and comparisons['header_sha256']['equal'])
same_ramdisk=bool(winner and comparisons['ramdisk_sha256']['equal'])
same_dtb=bool(winner and comparisons['dtb_sha256']['equal'])
save('recovery-comparison.json',{'original':old_geometry,'recovered':winner['geometry'] if winner else None,'comparison':comparisons,'recovered_path':str(dest/'vendor_boot.img') if winner else None,'header_identical':same_header,'ramdisk_identical':same_ramdisk,'dtb_bundle_identical':same_dtb})
summary={'kernel_release':fb144['kernel_release'],'stock_vendor_boot_recovered':bool(winner),'stock_vendor_boot_payload_hash_verified':bool(winner),'stock_vendor_boot_avbtool_pass':bool(winner and winner['avbtool'].get('returncode')==0),'recovered_path':str(dest/'vendor_boot.img') if winner else None,'source_candidates':len(sources),'header_identical':same_header,'ramdisk_identical':same_ramdisk,'dtb_bundle_identical':same_dtb,'prior_integration_requires_review':bool(not winner or not (same_header and same_ramdisk and same_dtb)),'trusted_device_key_verified':False,'candidate_avb_authenticated':False,'stock_images_modified':False,'device_writes':0,'build_performed':False,'flash_ready':False,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('STOCK VENDOR BOOT RECOVERED; STOCK PAYLOAD HASH PASS' if winner else 'STOCK VENDOR BOOT RECOVERY BLOCKED; NO MATCHING SOURCE')+'; NOT FLASHABLE\n')
print(f"FB145.2: source candidates={len(sources)}; stock recovery={'PASS' if winner else 'BLOCKED'}; header/ramdisk/DTB unchanged={same_header}/{same_ramdisk}/{same_dtb}")
if winner:print('RECOVERED: '+str(dest/'vendor_boot.img'))
else:print('OTA recovery blocked; see source-discovery.json and payload-extraction.json if present.')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
