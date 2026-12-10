#!/usr/bin/env python3
"""Independent offline audit of an extracted raw/signed kernel pair. No module loads."""
import argparse, hashlib, json, struct, subprocess, tempfile
from pathlib import Path
MARKER=b'~Module signature appended~\n'
def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(data): return hashlib.sha256(data).hexdigest()
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def regular(root,rel):
    p=root/rel
    require(not Path(rel).is_absolute() and '..' not in Path(rel).parts and p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()),'unsafe/missing file '+str(rel))
    return p
def split_signature(data):
    require(data.endswith(MARKER),'signature missing')
    end=len(data)-len(MARKER); require(end>=12,'truncated footer')
    algo,h,kind,signer,keyid,pad,n=struct.unpack('>BBBBB3sI',data[end-12:end])
    require((algo,h,kind,signer,keyid,pad)==(0,0,2,0,0,b'\0'*3) and 0<n<end-12,'invalid PKCS7 footer')
    return data[:end-12-n],data[end-12-n:end-12]
def embedded_certificate(path):
    symbols={}
    for line in subprocess.check_output(['readelf','-sW',str(path)],text=True).splitlines():
        a=line.split()
        if a and a[-1] in ('system_certificate_list','system_certificate_list_size'):
            require(a[-1] not in symbols,'duplicate certificate symbol');symbols[a[-1]]=(int(a[1],16),int(a[-2]))
    with path.open('rb') as f:
        h=f.read(64);require(h[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',h,18)[0]==183,'not ARM64 ELF64')
        off=struct.unpack_from('<Q',h,40)[0];ent,n=struct.unpack_from('<HH',h,58);require(ent==64 and n and off+n*ent<=path.stat().st_size,'bad section table')
        def get(name,size):
            addr,i=symbols[name];require(0<i<n,'bad section index');f.seek(off+i*ent);s=struct.unpack('<IIQQQQIIQQ',f.read(64));d=addr-s[3]
            require(s[1]!=8 and 0<=d<=s[5]-size and s[4]+d+size<=path.stat().st_size,'bad symbol bounds');f.seek(s[4]+d);return f.read(size)
        ncert=int.from_bytes(get('system_certificate_list_size',8),'little');require(0<ncert<65536,'certificate size');b=get('system_certificate_list',ncert)
    require(len(b)>=2 and b[0]==48,'not DER');n=b[1];start=2
    if n&128:
        k=n&127;require(1<=k<=4 and len(b)>=2+k,'bad DER length');n=int.from_bytes(b[2:2+k],'big');start+=k
    end=start+n;require(end<=len(b) and not any(b[end:]),'unexpected certificate bytes');return b[:end]
def audit(raw,signed,manifest,inventory,public):
    require(manifest.get('flash_ready') is False and manifest.get('modules_linked') is True,'invalid manifest')
    release=manifest['kernelrelease'];require(release==inventory['release'],'release mismatch')
    files=manifest['files']
    for n,r in files.items():
        p=regular(raw,n);require(p.stat().st_size==r['bytes'] and digest(p)==r['sha256'],'raw manifest mismatch '+n)
    modules={n for n in files if n.endswith('.ko')};rows=inventory['modules'];by={r['path']:r for r in rows}
    require(modules and len(modules)==manifest['module_count']==inventory['module_count']==len(rows)==len(by) and set(by)==modules,'module inventory mismatch')
    actual={p.relative_to(signed).as_posix() for p in signed.rglob('*') if p.is_file() or p.is_symlink()}
    actual_modules={n for n in actual if n.endswith('.ko')};require(actual_modules=={'kernel/'+n for n in modules},'signed module set mismatch')
    require(all(n in actual_modules or (n.startswith('modules.') and '/' not in n) for n in actual),'unexpected signed archive path')
    for n in ('modules.builtin','modules.builtin.modinfo'):
        require(n in files,'builtin metadata absent');p=regular(signed,n);require(digest(p)==files[n]['sha256']==inventory['builtin_sha256'][n],'builtin metadata mismatch')
    cert=public.read_bytes();require(sha(cert)==inventory['certificate_sha256'] and cert==embedded_certificate(regular(raw,'vmlinux')),'certificate mismatch')
    verified=[]
    with tempfile.TemporaryDirectory() as d:
        t=Path(d);pem=t/'cert.pem';pem.write_bytes(subprocess.check_output(['openssl','x509','-inform','DER','-outform','PEM'],input=cert))
        for n in sorted(modules):
            p=regular(signed,'kernel/'+n);data=p.read_bytes();payload,sig=split_signature(data);r=by[n]
            require(sha(payload)==r['raw_sha256']==files[n]['sha256'] and payload==regular(raw,n).read_bytes(),'signed payload mismatch '+n)
            require(sha(data)==r['signed_sha256'],'signed hash mismatch '+n)
            (t/'payload').write_bytes(payload);(t/'sig').write_bytes(sig)
            subprocess.run(['openssl','cms','-verify','-binary','-inform','DER','-in',str(t/'sig'),'-content',str(t/'payload'),'-certfile',str(pem),'-nointern','-CAfile',str(pem),'-purpose','any','-out','/dev/null'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            verified.append(n)
    return {'stage':'K009.8.1.16','release':release,'verified_raw_files':len(files),'verified_signed_modules':len(verified),'certificate_sha256':sha(cert),'verified_modules':verified,'signature_trust_verified':True,'runtime_verified':False,'flash_ready':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','signed','manifest','inventory','public','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=audit(a.raw,a.signed,json.loads(a.manifest.read_text()),json.loads(a.inventory.read_text()),a.public);a.output.write_text(json.dumps(r,indent=2)+'\n');print('Verified signatures:',r['verified_signed_modules'])
