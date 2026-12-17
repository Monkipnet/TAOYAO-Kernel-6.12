#!/usr/bin/env bash
# Build an isolated module-only CPIO and inspect the stock boot ramdisk metadata.
# No boot image is repacked, no init or security settings are changed.
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB111-RAMDISK-NOT-FLASHABLE}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch111-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$B" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,tarfile,json,hashlib,time,struct,stat,gzip,io,os,subprocess,shutil,tempfile
base,stage,b,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
batches={100:'BjBg7GUq',101:'yqXHhGg6',103:'etBhAfXY',107:'ctJN6PH6',108:'qm6rfBxM',110:'M5xZF3RS'}
def raw(batch,name):
    stem=f'K17555-fast-batch{batch}-reports-{batches[batch]}'
    p=base/stem/name
    if p.is_file():
        if p.stat().st_size>24*1024*1024: raise ValueError('oversized report')
        return p.read_bytes()
    with tarfile.open(base/(stem+'.tar.gz'),'r:gz') as t:
        m=t.getmember(stem+'/'+name)
        if not m.isfile() or m.size>24*1024*1024: raise ValueError('invalid report member')
        return t.extractfile(m).read()
def j(batch,name='summary.json'): return json.loads(raw(batch,name))
def save(name,doc): (out/name).write_text(json.dumps(doc,indent=2)+'\n')
def sha(data): return hashlib.sha256(data).hexdigest()
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()
def norm(p): return pathlib.PurePosixPath(p).name.removesuffix('.ko').replace('-','_')
def align(n,a=4): return (n+a-1)//a*a
full,prior,audit,stock,build=(j(i) for i in (103,108,110,107,101))
if not audit['static_pass'] or not all(audit[k] for k in ('manifest_pass','hash_pass','hard_dependency_pass','soft_dependency_pass')):
    raise ValueError('FB110 baseline validation failed')
release=prior['kernel_release']
if release!=full['kernel_release'] or release!=audit['kernel_release']: raise ValueError('kernel release mismatch')
if (b/'.config').read_bytes()!=raw(100,'config.after') or digest(b/'arch/arm64/boot/Image')!=build['image_sha256'] or digest(b/'Module.symvers')!=build['module_symvers_sha256']:
    raise ValueError('build artifacts changed')
root=pathlib.Path(prior['candidate']); flat=root/'primary-first-stage.NOT-FLASHABLE/lib/modules'
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
records=j(108,'native-first-stage-inventory.json'); modules={r['module']:r for r in records}
if len(records)!=len(modules) or len(modules)!=audit['candidate_modules']: raise ValueError('module count mismatch')
names={n:r['file'] for n,r in modules.items()}; order=list(modules)
if len(set(names.values()))!=len(order): raise ValueError('duplicate file')
if (root/'modules.load.PRIMARY.REVIEW.txt').read_text().splitlines()!=list(names.values()): raise ValueError('manifest changed')
graph={}
for line in (tree/'modules.dep').read_text().splitlines():
    l,sep,r=line.partition(':')
    if sep: graph[norm(l)]=[norm(x) for x in r.split()]
builtin={norm(x) for x in (tree/'modules.builtin').read_text().splitlines() if x.strip()}
positions={n:i for i,n in enumerate(order)}
payload={}; dep=[]
for n,r in modules.items():
    fn=names[n]
    if pathlib.PurePosixPath(fn).name!=fn or not fn.endswith('.ko'): raise ValueError('invalid filename')
    p=flat/fn
    if p.is_symlink() or not p.is_file(): raise ValueError('missing module '+n)
    data=p.read_bytes()
    if sha(data)!=r['sha256']: raise ValueError('module hash mismatch '+n)
    payload['lib/modules/'+fn]=data
    if n not in graph: raise ValueError('missing dependency metadata '+n)
    deps=[d for d in graph[n] if d not in builtin]
    if any(d not in positions or positions[d]>=positions[n] for d in deps): raise ValueError('dependency order changed '+n)
    dep.append(fn+': '+' '.join(names[d] for d in deps))
payload['lib/modules/modules.load']=('\n'.join(names.values())+'\n').encode()
payload['lib/modules/modules.dep']=('\n'.join(dep)+'\n').encode()
# Preserve only existing soft dependency metadata for the selected module set.
soft=[]
p=tree/'modules.softdep'
if p.is_file():
    for line in p.read_text().splitlines():
        toks=line.split()
        if len(toks)<2 or toks[0]!='softdep' or norm(toks[1]) not in modules: continue
        n=norm(toks[1]); group=None
        for tok in toks[2:]:
            if tok in ('pre:','post:'): group=tok; continue
            if group is None: raise ValueError('invalid soft dependency')
            d=norm(tok)
            if d in builtin: continue
            if d not in positions or (group=='pre:' and positions[d]>=positions[n]) or (group=='post:' and positions[d]<=positions[n]):
                raise ValueError('soft dependency order changed '+n)
        soft.append(line)
payload['lib/modules/modules.softdep']=('\n'.join(soft)+'\n' if soft else '').encode()
candidate=stage/out.name; candidate.mkdir()
archive=candidate/'first-stage-modules.NOT-FLASHABLE.cpio'
def write_entry(f,name,mode,data,ino,nlink=1):
    rawname=name.encode()+b'\0'
    fields=[ino,mode,0,0,nlink,0,len(data),0,0,0,0,len(rawname),0]
    f.write(b'070701'+b''.join(f'{v:08x}'.encode() for v in fields))
    f.write(rawname); f.write(b'\0'*((-f.tell())%4))
    f.write(data); f.write(b'\0'*((-f.tell())%4))
with archive.open('wb') as f:
    for i,name in enumerate(('lib','lib/modules'),1): write_entry(f,name,stat.S_IFDIR|0o755,b'',i,2)
    for i,(name,data) in enumerate(sorted(payload.items()),3): write_entry(f,name,stat.S_IFREG|0o644,data,i)
    write_entry(f,'TRAILER!!!',0,b'',len(payload)+3)
# Parse archives only in memory. Never unpack or execute stock ramdisk content.
MAX=128*1024*1024
def parse(data):
    pos=0; entries={}; trailers=0
    while pos<len(data):
        if data[pos:pos+6] not in (b'070701',b'070702'):
            if data[pos]==0: pos+=1; continue
            raise ValueError('unexpected cpio data')
        if pos+110>len(data): raise ValueError('truncated cpio header')
        v=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        mode,size,ns=v[1],v[6],v[11]; pos+=110
        if not 1<=ns<=4096 or pos+ns>len(data): raise ValueError('invalid cpio name')
        rn=data[pos:pos+ns]
        if not rn.endswith(b'\0'): raise ValueError('invalid cpio name termination')
        name=rn[:-1].decode(); pos=align(pos+ns)
        if pos+size>len(data): raise ValueError('truncated cpio data')
        content=data[pos:pos+size]; pos=align(pos+size)
        if name=='TRAILER!!!': trailers+=1; continue
        path=pathlib.PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts: raise ValueError('unsafe cpio path')
        name=str(path)
        # Multiple entries in stock can be legitimate overlays; record them.
        entries.setdefault(name,[]).append((mode,content))
        if len(entries)>100000: raise ValueError('too many cpio entries')
    if trailers==0: raise ValueError('missing cpio trailer')
    return entries
roundtrip=parse(archive.read_bytes())
actual={n:sha(v[0][1]) for n,v in roundtrip.items() if len(v)==1 and stat.S_ISREG(v[0][0])}
if actual!={n:sha(d) for n,d in payload.items()}: raise ValueError('module payload roundtrip mismatch')
save('module-payload-inventory.json',[{'path':n,'sha256':sha(d),'bytes':len(d)} for n,d in sorted(payload.items())])
del payload,roundtrip
def decompress(raw):
    if raw.startswith((b'070701',b'070702')): return raw,'newc'
    if raw.startswith(b'\x1f\x8b'):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f: data=f.read(MAX+1)
        if len(data)>MAX: raise ValueError('expanded ramdisk too large')
        return data,'gzip'
    if raw.startswith((b'\x04\x22\x4d\x18',b'\x02\x21\x4c\x18')):
        if not shutil.which('lz4'): raise RuntimeError('lz4 missing')
        with tempfile.TemporaryFile() as f:
            f.write(raw); f.seek(0)
            proc=subprocess.Popen(['lz4','-dc'],stdin=f,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                data=proc.stdout.read(MAX+1)
                if len(data)>MAX: raise ValueError('expanded ramdisk too large')
                if proc.wait()!=0: raise ValueError('lz4 decode failed')
            finally:
                if proc.poll() is None: proc.kill();proc.wait()
        return data,'lz4'
    raise ValueError('unsupported ramdisk encoding')
# Inspect only the stock sibling boot images or explicitly supplied reference.
# These references are not proven signed/compatible merely by parsing.
source=pathlib.Path(stock['source'])
explicit=os.environ.get('TAOYAO_STOCK_BOOT')
paths=[pathlib.Path(explicit)] if explicit else [source.with_name('boot.img'),source.with_name('init_boot.img')]
boot_review=[]
for p in paths:
    item={'path':str(p),'exists':p.is_file(),'init_executable_reference':False}
    if not p.is_file(): boot_review.append(item); continue
    try:
        with p.open('rb') as f:
            h=f.read(4096)
            if len(h)<1580 or h[:8]!=b'ANDROID!': raise ValueError('unsupported Android boot header')
            kernel,ramdisk=struct.unpack_from('<II',h,8); version=struct.unpack_from('<I',h,40)[0]
            if version not in (3,4): raise ValueError('only boot v3/v4 supported')
            offset=4096+align(kernel,4096)
            item.update(header_version=version,ramdisk_bytes=ramdisk)
            if not ramdisk: raise ValueError('no generic ramdisk')
            if ramdisk>MAX or offset+ramdisk>p.stat().st_size: raise ValueError('invalid ramdisk range')
            f.seek(offset); data=f.read(ramdisk)
        item['ramdisk_sha256']=sha(data)
        cpio,codec=decompress(data); entries=parse(cpio)
        item.update(compression=codec,entry_count=len(entries),parsed=True)
        init=entries.get('init',[])
        if len(init)==1:
            mode,content=init[0]
            arm64=len(content)>=20 and content[:4]==b'\x7fELF' and content[4:6]==b'\x02\x01' and struct.unpack_from('<H',content,18)[0]==183
            item['init_executable_reference']=bool(stat.S_ISREG(mode) and mode&0o111 and arm64)
            item['init_sha256']=sha(content) if stat.S_ISREG(mode) else None
        item['init_entry_count']=len(init)
        item['init_rc_present']='init.rc' in entries or 'system/etc/init/hw/init.rc' in entries
        item['stock_module_entry_count']=sum(n.endswith('.ko') for n in entries)
        item['duplicate_entry_count']=sum(len(v)>1 for v in entries.values())
    except (ValueError,OSError,RuntimeError) as e:
        item['review_reason']=str(e)
    boot_review.append(item)
save('stock-generic-ramdisk-review.json',boot_review)
frags=j(107,'stock-fragment-inventory.json')
vendor_review=[]
for f in frags:
    p=pathlib.Path(f['reference_path'])
    vendor_review.append({'fragment':f['index'],'reference_hash_match':p.is_file() and digest(p)==f['sha256'],
                          'fstab_reference_count':len(f.get('fstab',[]))})
save('vendor-reference-review.json',vendor_review)
init_refs=[r['path'] for r in boot_review if r['init_executable_reference']]
vendor_ok=bool(vendor_review) and all(r['reference_hash_match'] for r in vendor_review)
summary={'kernel_release':release,'candidate_modules':len(modules),'module_payload_path':str(archive),
         'module_payload_sha256':digest(archive),'module_payload_bytes':archive.stat().st_size,
         'module_payload_roundtrip_pass':True,'vendor_reference_intact':vendor_ok,
         'generic_init_reference_found':bool(init_refs),'generic_init_reference_count':len(init_refs),
         'generic_init_reference_paths':init_refs,'legacy_runtime_review_remaining':audit['legacy_review_remaining'],
         'stock_boot_verified_for_target':False,'complete_ramdisk_assembled':False,'android_init_integrated':False,
         'root_mount_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
         'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,
         'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('MODULE-ONLY CPIO PASS; '+('GENERIC INIT REFERENCE FOUND' if init_refs else 'GENERIC INIT REFERENCE REQUIRED')+'; NOT FLASHABLE\n')
print(f"FB111: modules={len(modules)}; CPIO roundtrip=PASS; vendor reference={vendor_ok}; generic init reference={bool(init_refs)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
