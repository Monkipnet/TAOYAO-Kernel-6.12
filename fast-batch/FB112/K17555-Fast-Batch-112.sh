#!/usr/bin/env bash
# Read-only stock ramdisk metadata and init reference validation.
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch112-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,tarfile,json,hashlib,time,struct,stat,gzip,io,os,subprocess,shutil,tempfile,collections
base,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stem='K17555-fast-batch111-reports-JMVvekVA'
def raw(name):
    p=base/stem/name
    if p.is_file():
        if p.stat().st_size>24*1024*1024: raise ValueError('oversized report')
        return p.read_bytes()
    with tarfile.open(base/(stem+'.tar.gz'),'r:gz') as t:
        m=t.getmember(stem+'/'+name)
        if not m.isfile() or m.size>24*1024*1024: raise ValueError('invalid report member')
        return t.extractfile(m).read()
def j(name): return json.loads(raw(name))
def save(name,doc): (out/name).write_text(json.dumps(doc,indent=2)+'\n')
def sha(data): return hashlib.sha256(data).hexdigest()
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()
MAX=128*1024*1024
def align(n,a=4): return (n+a-1)//a*a
prior=j('summary.json'); refs=j('stock-generic-ramdisk-review.json')
if not prior['module_payload_roundtrip_pass'] or not prior['vendor_reference_intact']: raise ValueError('FB111 baseline not validated')
payload=pathlib.Path(prior['module_payload_path'])
if not payload.is_file() or digest(payload)!=prior['module_payload_sha256']: raise ValueError('FB111 module payload missing or changed')
candidates=[x for x in refs if x.get('parsed') and x.get('ramdisk_sha256')]
if len(candidates)!=1: raise ValueError('FB111 stock boot reference missing or ambiguous')
ref=candidates[0]; p=pathlib.Path(os.environ.get('TAOYAO_STOCK_BOOT',ref['path']))
with p.open('rb') as f:
    h=f.read(4096)
    if len(h)<1580 or h[:8]!=b'ANDROID!': raise ValueError('unsupported Android boot header')
    kernel,ramdisk=struct.unpack_from('<II',h,8); version=struct.unpack_from('<I',h,40)[0]
    if version not in (3,4) or version!=ref['header_version']: raise ValueError('boot version changed or unsupported')
    offset=4096+align(kernel,4096)
    if ramdisk!=ref['ramdisk_bytes'] or not 0<ramdisk<=MAX or offset+ramdisk>p.stat().st_size: raise ValueError('invalid ramdisk range')
    f.seek(offset); data=f.read(ramdisk)
if sha(data)!=ref['ramdisk_sha256']: raise ValueError('stock generic ramdisk changed since FB111')
def decompress(raw):
    if raw.startswith((b'070701',b'070702')): return raw,'newc'
    if raw.startswith(b'\x1f\x8b'):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f: data=f.read(MAX+1)
        if len(data)>MAX: raise ValueError('expanded ramdisk too large')
        return data,'gzip'
    if raw.startswith((b'\x04\x22\x4d\x18',b'\x02\x21\x4c\x18')):
        if not shutil.which('lz4'): raise RuntimeError('lz4 missing')
        with tempfile.TemporaryFile() as tmp:
            tmp.write(raw);tmp.seek(0)
            proc=subprocess.Popen(['lz4','-dc'],stdin=tmp,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                data=proc.stdout.read(MAX+1)
                if len(data)>MAX: raise ValueError('expanded ramdisk too large')
                if proc.wait()!=0: raise ValueError('lz4 decode failed')
            finally:
                if proc.poll() is None: proc.kill();proc.wait()
        return data,'lz4'
    raise ValueError('unsupported ramdisk encoding')
def parse(data):
    pos=0; entries={}; groups=collections.defaultdict(list); trailers=0
    while pos<len(data):
        if data[pos:pos+6] not in (b'070701',b'070702'):
            if data[pos]==0: pos+=1; continue
            raise ValueError('unexpected cpio data')
        if pos+110>len(data): raise ValueError('truncated cpio header')
        v=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        ino,mode,nlink,size,ns=v[0],v[1],v[4],v[6],v[11]; pos+=110
        if not 1<=ns<=4096 or pos+ns>len(data): raise ValueError('invalid cpio name')
        rn=data[pos:pos+ns]
        if not rn.endswith(b'\0'): raise ValueError('invalid cpio name termination')
        name=rn[:-1].decode();pos=align(pos+ns)
        if pos+size>len(data): raise ValueError('truncated entry')
        content=data[pos:pos+size];pos=align(pos+size)
        if name=='TRAILER!!!': trailers+=1;continue
        path=pathlib.PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts: raise ValueError('unsafe cpio path')
        name=str(path)
        key=(trailers,v[7],v[8],ino)
        item={'mode':mode,'content':content,'nlink':nlink,'key':key}
        entries.setdefault(name,[]).append(item)
        if stat.S_ISREG(mode) and nlink>1: groups[key].append(item)
        if len(entries)>100000: raise ValueError('too many cpio entries')
    if trailers==0: raise ValueError('missing cpio trailer')
    return entries,groups
cpio,codec=decompress(data); entries,groups=parse(cpio)
if len(entries)!=ref['entry_count']: raise ValueError('stock entry count changed')
def typ(mode):
    return 'symlink' if stat.S_ISLNK(mode) else 'regular' if stat.S_ISREG(mode) else 'directory' if stat.S_ISDIR(mode) else 'other'
def resolve(path):
    # All resolution is confined to the archive namespace, never the host filesystem.
    todo=path.split('/'); done=[]; trace=[]; links=0
    while todo:
        part=todo.pop(0)
        if part in ('','.'): continue
        if part=='..':
            if not done: return 'OUTSIDE_ARCHIVE_NAMESPACE',None,trace
            done.pop();continue
        key='/'.join(done+[part]); matches=entries.get(key,[])
        if len(matches)>1: return 'AMBIGUOUS_ENTRY',key,trace
        if not matches:
            if todo and any(n.startswith(key+'/') for n in entries): done.append(part);continue
            return 'TARGET_NOT_IN_ARCHIVE',key,trace
        item=matches[0]
        if stat.S_ISLNK(item['mode']):
            links+=1
            if links>40: return 'LINK_LOOP_OR_LIMIT',key,trace
            try: target=item['content'].decode()
            except UnicodeDecodeError: return 'INVALID_LINK_TARGET',key,trace
            if not target or '\0' in target or len(target)>4096: return 'INVALID_LINK_TARGET',key,trace
            trace.append({'link':key,'target':target})
            if target.startswith('/'): done=[]
            todo=target.split('/')+todo
            continue
        if todo and not stat.S_ISDIR(item['mode']): return 'NON_DIRECTORY_PARENT',key,trace
        done.append(part)
    key='/'.join(done)
    return ('RESOLVED',key,trace) if len(entries.get(key,[]))==1 else ('TARGET_NOT_IN_ARCHIVE',key,trace)
def content_for(item):
    content=item['content']
    if not content and item['nlink']>1 and stat.S_ISREG(item['mode']):
        vals={x['content'] for x in groups.get(item['key'],[]) if x['content']}
        if len(vals)==1: return vals.pop(),'HARDLINK_CONTENT'
        if len(vals)>1: return None,'AMBIGUOUS_HARDLINK'
    return content,'DIRECT_CONTENT'
def elf_info(data,mode):
    # Structural identification only, never execute a binary.
    result={'regular_executable':bool(stat.S_ISREG(mode) and mode&0o111),'elf_arm64':False}
    if data is None or len(data)<64 or data[:6]!=b'\x7fELF\x02\x01': return result
    e_type,machine,version=struct.unpack_from('<HHI',data,16)
    ehsize=struct.unpack_from('<H',data,52)[0]
    result.update(elf_arm64=machine==183 and version==1 and e_type in (2,3) and ehsize==64,
                  elf_type=e_type,elf_machine=machine,bytes=len(data),sha256=sha(data))
    return result
init=entries.get('init',[])
status,target,trace=resolve('init')
review={'root_init_count':len(init),'root_init_type':typ(init[0]['mode']) if len(init)==1 else None,
        'resolution_status':status,'resolved_archive_path':target,'link_chain':trace,'valid_arm64_reference':False}
if status=='RESOLVED':
    item=entries[target][0]
    content,origin=content_for(item)
    meta=elf_info(content,item['mode'])
    review.update(resolved_type=typ(item['mode']),content_origin=origin,elf=meta,
                  valid_arm64_reference=meta['regular_executable'] and meta['elf_arm64'])
# Additional references are not selected automatically as replacements.
alternatives=[]
for name,items in sorted(entries.items()):
    if len(items)!=1 or name=='init' or pathlib.PurePosixPath(name).name not in ('init','init_second_stage'):
        continue
    item=items[0]
    if stat.S_ISREG(item['mode']):
        content,origin=content_for(item)
        alternatives.append({'path':name,'type':typ(item['mode']),'metadata':elf_info(content,item['mode'])})
    elif stat.S_ISLNK(item['mode']):
        alt_status,alt_target,alt_trace=resolve(name)
        alternatives.append({'path':name,'type':'symlink','resolution_status':alt_status,'resolved_path':alt_target})
save('init-reference-review.json',review)
save('alternative-init-references.json',alternatives)
metadata={'source':str(p),'stock_ramdisk_sha256':sha(data),'compression':codec,
          'entry_count':len(entries),'duplicate_paths':sum(len(v)>1 for v in entries.values()),
          'init_rc_present':'init.rc' in entries or 'system/etc/init/hw/init.rc' in entries,
          'stock_module_count':sum(n.endswith('.ko') for n in entries),
          'recovery_named_entries_present':any('recovery' in pathlib.PurePosixPath(n).name.lower() for n in entries)}
save('generic-ramdisk-validation.json',metadata)
summary={'kernel_release':prior['kernel_release'],'stock_ramdisk_hash_match':True,
         'module_payload_hash_match':True,'generic_ramdisk_entry_count':len(entries),
         'root_init_type':review['root_init_type'],'init_resolution_status':status,
         'init_reference_valid_arm64':review['valid_arm64_reference'],'alternative_reference_count':len(alternatives),
         'stock_boot_verified_for_target':False,'complete_ramdisk_assembled':False,'android_init_integrated':False,
         'root_mount_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
         'source_changes':0,'stock_images_modified':False,'build_performed':False,'device_writes':0,
         'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('STOCK INIT STATIC REFERENCE PASS' if review['valid_arm64_reference'] else 'STOCK INIT REFERENCE REVIEW')+'; NOT FLASHABLE\n')
print(f"FB112: stock ramdisk hash=PASS; entries={len(entries)}; init={review['root_init_type']}; resolution={status}; ARM64={review['valid_arm64_reference']}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
