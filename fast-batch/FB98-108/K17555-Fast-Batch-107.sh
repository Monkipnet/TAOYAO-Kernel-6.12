#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB107-STOCK-RAMDISK-REFERENCE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch107-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,os,tarfile,zipfile,json,hashlib,struct,re,time,io,gzip,subprocess,shutil,contextlib,stat
base,stage,out=map(pathlib.Path,sys.argv[1:])
def save(name,v):(out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(batch,name):
    p=base/batch/name
    if p.is_file():return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>24*1024*1024:raise ValueError(name)
        return t.extractfile(m).read()
def j(batch,name):return json.loads(prior(batch,name))
def sha(d):return hashlib.sha256(d).hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
start=time.monotonic()
fb106='K17555-fast-batch106-reports-xGYzX02z'
fb105='K17555-fast-batch105-reports-37KTxRKl'
last=j(fb106,'summary.json')
if last['cpio_roundtrip']!='PASS' or last['module_count']!=26:raise ValueError('FB106 baseline incomplete')
reference=prior('K17555-fast-batch90-reports-xolXS2GN','stock-base.dtb')
if sha(reference)!='c51bb32b3be2fdcc8d2c2bc9d52077d1490dc848b81625af386ac6ab3fef1317':
    raise ValueError('Stock DTB reference changed')
ref_total=struct.unpack_from('>I',reference,4)[0]
if reference[:4]!=b'\xd0\x0d\xfe\xed' or not 40<=ref_total<=len(reference):raise ValueError('Invalid stock FDT')
ref_hash=sha(reference[:ref_total])
first={r['module'] for r in j(fb105,'first-stage-module-inventory.json')}
# Header v3/v4 reference parser; never change image bytes or bootloader state.
MAX_IMAGE=768*1024*1024;MAX_RD=256*1024*1024;MAX_CPIO=512*1024*1024
def align(n,a):return (n+a-1)//a*a
def exact(f,offset,size):
    f.seek(offset);d=f.read(size)
    if len(d)!=size:raise ValueError('Truncated image section')
    return d
def header(f,size):
    if not 2128<=size<=MAX_IMAGE:raise ValueError('Image size outside bounded range')
    h=exact(f,0,2128)
    if h[:8]!=b'VNDRBOOT':raise ValueError('Not an Android vendor boot image')
    version,page=struct.unpack_from('<II',h,8)
    rd=struct.unpack_from('<I',h,24)[0];hs,dt=struct.unpack_from('<II',h,2096)
    if version not in (3,4) or page not in (2048,4096,8192,16384,32768,65536) or hs!=(2112 if version==3 else 2128):
        raise ValueError('Unsupported vendor boot header')
    if not 0<rd<=MAX_RD or not 0<dt<=64*1024*1024:raise ValueError('Unexpected ramdisk/DTB size')
    rd_off=align(hs,page);dt_off=rd_off+align(rd,page);table_off=dt_off+align(dt,page)
    if dt_off+dt>size:raise ValueError('Truncated DTB')
    dtb=exact(f,dt_off,dt);hashes=[];idx=0
    while True:
        off=dtb.find(b'\xd0\x0d\xfe\xed',idx)
        if off<0:break
        idx=off+4
        if off+40>len(dtb):continue
        total=struct.unpack_from('>I',dtb,off+4)[0]
        if 40<=total<=len(dtb)-off:
            blob=dtb[off:off+total];hashes.append({'offset':off,'bytes':total,'sha256':sha(blob)})
    desc={'version':version,'page_size':page,'ramdisk_bytes':rd,'dtb_bytes':dt,
          'ramdisk_offset':rd_off,'dtb_offset':dt_off,'dtb_blobs':hashes,
          'stock_dtb_match':any(x['sha256']==ref_hash for x in hashes),
          'board_name':h[2080:2096].split(b'\0',1)[0].decode(errors='replace'),'fragments':[]}
    if version==3:desc['fragments']=[{'index':0,'name':'vendor-ramdisk','type':0,'offset':0,'bytes':rd}]
    else:
        ts,count,es,bc=struct.unpack_from('<4I',h,2112)
        if count>256 or es<108 or es>4096 or ts!=count*es or table_off+ts>size or table_off+align(ts,page)+bc>size:
            raise ValueError('Invalid vendor ramdisk fragment table')
        if not count:raise ValueError('No vendor ramdisk fragments')
        table=exact(f,table_off,ts);ranges=[]
        for i in range(count):
            entry=table[i*es:(i+1)*es];length,offset,typ=struct.unpack_from('<III',entry)
            if not length or offset+length>rd or typ not in (0,1,2,3):raise ValueError('Invalid fragment extent or type')
            if any(offset<z and a<offset+length for a,z in ranges):raise ValueError('Overlapping fragments')
            ranges.append((offset,offset+length))
            desc['fragments'].append({'index':i,'name':entry[12:44].split(b'\0',1)[0].decode(errors='replace'),
                'type':typ,'offset':offset,'bytes':length,'board_id':list(struct.unpack_from('<16I',entry,44))})
        desc['bootconfig_bytes']=bc
    return desc
# Search already-existing extracted images and ZIP central directories only.
# No whole-ROM extraction, no donor images, no kernel/output scans.
candidates=[];seen=set();scanned=0;truncated=False
explicit=os.environ.get('TAOYAO_VENDOR_BOOT')
explicit_zip=os.environ.get('TAOYAO_ROM_ZIP')
def add_image(p):
    key=(str(p),None)
    if key not in seen and p.is_file():seen.add(key);candidates.append(key)
def add_zip(p):
    if not p.is_file():return
    try:
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                name=pathlib.PurePosixPath(info.filename).name.lower()
                if re.fullmatch(r'vendor_boot(?:_[ab])?\.img',name) and 2128<=info.file_size<=MAX_IMAGE:
                    key=(str(p),info.filename)
                    if key not in seen:seen.add(key);candidates.append(key)
    except (OSError,zipfile.BadZipFile) as e:
        candidates.append((str(p),'ZIP_ERROR:'+str(e)))
if explicit:add_image(pathlib.Path(explicit))
if explicit_zip:add_zip(pathlib.Path(explicit_zip))
if not explicit and not explicit_zip:
    roots=[base.parent,pathlib.Path('/root/k9355-uz4tr4pw'),pathlib.Path('/root/TAOYAO')]
    scan_start=time.monotonic()
    for root0 in roots:
        if not root0.is_dir():continue
        for dirpath,dirs,files in os.walk(root0,followlinks=False):
            here=pathlib.Path(dirpath);depth=len(here.relative_to(root0).parts);scanned+=1
            if scanned>16000 or time.monotonic()-scan_start>20:truncated=True;break
            dirs[:]=[d for d in dirs if depth<9 and d not in ('kernel','out','.git','system','vendor','vendor_dlkm','userdata','obj','node_modules')
                     and not re.search(r'GARNET|VERMEER|FB10[0-9]|MODULE-SET|NATIVE-MODULES|\.k009-toolchain',d,re.I)]
            for name in files:
                p=here/name;label=str(p)
                if re.search(r'GARNET|VERMEER|donor',label,re.I):continue
                if re.search(r'NOT-FLASHABLE|candidate',label,re.I) and not re.search(r'stock|original|reference',name,re.I):continue
                if re.fullmatch(r'vendor[-_]boot(?:[_-](?:stock|reference|original|a|b))*\.img',name,re.I) or re.fullmatch(r'(?:stock|original)[-_]vendor[-_]boot\.img',name,re.I):add_image(p)
                elif name.lower().endswith('.zip') and 'taoyao' in name.lower():add_zip(p)
            if len(candidates)>80:truncated=True;break
        if truncated:break
@contextlib.contextmanager
def open_candidate(path,member):
    if member:
        with zipfile.ZipFile(path) as z:
            info=z.getinfo(member)
            with z.open(info) as f:yield f,info.file_size
    else:
        p=pathlib.Path(path)
        with p.open('rb') as f:yield f,p.stat().st_size
review=[];matching=[]
for path,member in candidates:
    item={'path':path,'zip_member':member}
    try:
        with open_candidate(path,member) as (f,size):
            h=header(f,size);item.update(h)
            if h['stock_dtb_match']:
                rd=exact(f,h['ramdisk_offset'],h['ramdisk_bytes'])
                item['ramdisk_sha256']=sha(rd)
                matching.append(item)
    except Exception as e:item['error']=str(e)
    review.append(item)
save('vendor-boot-discovery.json',{'candidates':review,'directories_visited':scanned,'scan_truncated':truncated,'reference_dtb_sha256':ref_hash})
# Same DTB is necessary but not sufficient for unique ramdisk identity.
# Only equivalent fragment layouts + content can be selected automatically.
groups={}
for item in matching:
    key=(item['ramdisk_sha256'],json.dumps(item['fragments'],sort_keys=True))
    groups.setdefault(key,[]).append(item)
selected=next(iter(groups.values()))[0] if len(groups)==1 and (not truncated or explicit or explicit_zip) else None
if not selected:
    save('summary.json',{'vendor_boot_candidates':len(review),'stock_dtb_matches':len(matching),
        'distinct_matching_ramdisks':len(groups),'scan_truncated':truncated,
        'stock_ramdisk_recovered':False,'android_init_integrated':False,'flash_ready':False,
        'reason':'No unambiguous exact-DTB-matched vendor boot. Supply TAOYAO_VENDOR_BOOT or TAOYAO_ROM_ZIP.',
        'elapsed_seconds':round(time.monotonic()-start,1)})
    (out/'status').write_text('STOCK VENDOR BOOT SELECTION BLOCKED; NOT FLASHABLE\n')
    print(f'FB107: candidates={len(review)}; DTB matches={len(matching)}; stock selection BLOCKED')
    sys.exit(0)
candidate=stage/out.name;candidate.mkdir()
(out/'candidate-path.txt').write_text(str(candidate)+'\n')
with open_candidate(selected['path'],selected['zip_member']) as (f,size):
    h=header(f,size);rd=exact(f,h['ramdisk_offset'],h['ramdisk_bytes'])
if sha(rd)!=selected['ramdisk_sha256']:raise ValueError('Vendor ramdisk changed during selection')
(candidate/'vendor-ramdisk.REFERENCE.bin').write_bytes(rd)
# Parse fragments in memory without unpacking arbitrary files/symlinks into the workspace.
def decompress(raw):
    if raw.startswith((b'070701',b'070702')):return raw,'newc'
    if raw.startswith(b'\x1f\x8b'):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:d=f.read(MAX_CPIO+1)
        if len(d)>MAX_CPIO:raise ValueError('Expanded ramdisk exceeds limit')
        return d,'gzip'
    if raw.startswith((b'\x04\x22\x4d\x18',b'\x02\x21\x4c\x18')):
        if not shutil.which('lz4'):raise RuntimeError('lz4 utility missing')
        # Bounded output, no writes beyond this candidate directory.
        inp=candidate/'fragment.decompress.tmp';inp.write_bytes(raw)
        proc=subprocess.Popen(['lz4','-dc',str(inp)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:
            d=proc.stdout.read(MAX_CPIO+1)
            if len(d)>MAX_CPIO:proc.kill();raise ValueError('Expanded ramdisk exceeds limit')
            if proc.wait()!=0:raise ValueError('lz4 decompression failed')
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
            inp.unlink(missing_ok=True)
        return d,'lz4'
    raise ValueError('Unknown vendor ramdisk compression')
def parse_cpio(d):
    pos=0;entries=[];trailers=0
    while pos<len(d):
        if d[pos:pos+6] not in (b'070701',b'070702'):
            if d[pos]==0:pos+=1;continue
            raise ValueError('Unexpected CPIO data')
        if pos+110>len(d):raise ValueError('Truncated CPIO header')
        v=[int(d[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        mode,size,ns=v[1],v[6],v[11];pos+=110
        if not 1<=ns<=4096 or pos+ns>len(d):raise ValueError('Invalid CPIO name')
        raw=d[pos:pos+ns]
        if not raw.endswith(b'\0'):raise ValueError('Invalid CPIO name termination')
        name=raw[:-1].decode(errors='replace');pos=align(pos+ns,4)
        if pos+size>len(d):raise ValueError('Truncated CPIO file')
        data=d[pos:pos+size];pos=align(pos+size,4)
        if name=='TRAILER!!!':trailers+=1;continue
        pp=pathlib.PurePosixPath(name)
        if pp.is_absolute() or '..' in pp.parts:raise ValueError('Unsafe archive entry')
        entries.append((str(pp),mode,data))
        if len(entries)>100000:raise ValueError('Too many ramdisk entries')
    if not trailers:raise ValueError('CPIO trailer missing')
    return entries
native_names={r['module'] for r in j('K17555-fast-batch101-reports-yqXHhGg6','native-module-abi.json')}
native_names.update(r['name'] for r in j('K17555-fast-batch103-reports-etBhAfXY','external-abi.json') if not r['problems'])
frag_reports=[];all_load=[]
for frag in h['fragments']:
    idx=frag['index'];raw=rd[frag['offset']:frag['offset']+frag['bytes']]
    raw_path=candidate/f'fragment-{idx:03d}.REFERENCE.bin';raw_path.write_bytes(raw)
    report=dict(frag,sha256=sha(raw),reference_path=str(raw_path),lists=[],fstab=[],init_files=[],stock_modules=[],parsed=False)
    try:
        data,codec=decompress(raw);entries=parse_cpio(data)
        report.update(compression=codec,expanded_bytes=len(data),entry_count=len(entries),parsed=True)
        for name,mode,contents in entries:
            if not stat.S_ISREG(mode):continue
            pp=pathlib.PurePosixPath(name);bn=pp.name
            if bn.endswith('.ko'):
                report['stock_modules'].append({'name':norm(bn),'path':name,'sha256':sha(contents)})
            if bn.startswith('modules.load') and len(contents)<=1024*1024:
                vals=[norm(l.split('#',1)[0].strip()) for l in contents.decode(errors='replace').splitlines() if l.split('#',1)[0].strip()]
                item={'fragment':idx,'type':frag['type'],'path':name,'entries':len(vals),'modules':vals,
                      'present_in_native_set':[v for v in vals if v in native_names],
                      'not_in_native_set':[v for v in vals if v not in native_names],
                      'missing_from_FB106_first_stage':[v for v in vals if v not in first],
                      'sha256':sha(contents),'eligible_for_normal_boot_review':frag['type']!=2 and 'recovery' not in bn.lower()}
                report['lists'].append(item);all_load.append(item)
                (out/f'fragment-{idx:03d}-modules-load-{len(report["lists"]):02d}.txt').write_bytes(contents)
            elif bn.startswith('fstab') and len(contents)<=1024*1024:
                txt=contents.decode(errors='replace')
                report['fstab'].append({'path':name,'sha256':sha(contents),'first_stage_mount_present':'first_stage_mount' in txt,
                    'avb_present':bool(re.search(r'\bavb(?:=|\b)',txt)),'encryption_flags_present':bool(re.search(r'fileencryption|metadata_encryption',txt))})
            elif bn=='init' or bn.endswith('.rc'):
                report['init_files'].append({'path':name,'sha256':sha(contents),'bytes':len(contents)})
    except Exception as e:report['error']=str(e)
    frag_reports.append(report)
save('stock-fragment-inventory.json',frag_reports)
save('stock-module-load-review.json',all_load)
normal=[x for x in all_load if x['eligible_for_normal_boot_review']]
summary={'source':selected['path'],'zip_member':selected['zip_member'],'header_version':h['version'],
         'dtb_match':True,'vendor_ramdisk_bytes':len(rd),'ramdisk_sha256':sha(rd),'candidate':str(candidate),
         'stock_ramdisk_recovered':True,'fragment_count':len(frag_reports),'fragments_parsed':sum(x['parsed'] for x in frag_reports),
         'normal_module_load_lists':len(normal),'stock_load_entries':sum(x['entries'] for x in normal),
         'stock_load_names_not_in_native':sorted({n for x in normal for n in x['not_in_native_set']}),
         'stock_names_missing_from_FB106':sorted({n for x in normal for n in x['missing_from_FB106_first_stage']}),
         'fstab_files':sum(len(x['fstab']) for x in frag_reports),'init_files':sum(len(x['init_files']) for x in frag_reports),
         'android_init_integrated':False,'stock_images_modified':False,'device_writes':0,'flash_ready':False,
         'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('STOCK RAMDISK REFERENCE RECOVERED; INIT/MODULE LIST REVIEW REQUIRED; NOT FLASHABLE\n')
print(f"FB107: stock DTB match PASS; fragments={summary['fragments_parsed']}/{summary['fragment_count']}; normal load lists={len(normal)}; stock modules in lists={summary['stock_load_entries']}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
