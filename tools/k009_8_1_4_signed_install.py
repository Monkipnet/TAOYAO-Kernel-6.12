#!/usr/bin/env python3
"""Validate signed installation products from the SAME kernel build. Offline only."""
import argparse, hashlib, json, struct, subprocess, tempfile
from pathlib import Path

MARKER=b"~Module signature appended~\n"
def sha(data):return hashlib.sha256(data).hexdigest()
def split_signature(data):
    if not data.endswith(MARKER):raise ValueError("unsigned module")
    end=len(data)-len(MARKER)
    if end<12:raise ValueError("truncated signature")
    algo,h,idtype,signer,keyid,pad,length=struct.unpack(">BBBBB3sI",data[end-12:end])
    if idtype!=2 or signer or keyid or pad!=b"\0"*3 or not 0<length<end-12:raise ValueError("invalid PKCS7 footer")
    return data[:end-12-length],data[end-12-length:end-12]
def embedded_certificate(path):
    symbols={}
    for line in subprocess.check_output(["readelf","-sW",str(path)],text=True).splitlines():
        a=line.split()
        if a and a[-1] in ("system_certificate_list","system_certificate_list_size"):
            if a[-1] in symbols:raise ValueError("duplicate symbol")
            symbols[a[-1]]=(int(a[1],16),int(a[-2]))
    with path.open("rb") as f:
        h=f.read(64)
        if h[:6]!=b"\x7fELF\x02\x01":raise ValueError("bad ELF")
        off=struct.unpack_from("<Q",h,40)[0];ents,n=struct.unpack_from("<HH",h,58)
        if ents!=64 or off+n*ents>path.stat().st_size:raise ValueError("section bounds")
        def get(name,size):
            addr,i=symbols[name]
            if i>=n:raise ValueError("bad section")
            f.seek(off+i*ents);s=struct.unpack("<IIQQQQIIQQ",f.read(64));d=addr-s[3]
            if s[1]==8 or not 0<=d<=s[5]-size or s[4]+d+size>path.stat().st_size:raise ValueError("bad symbol bounds")
            f.seek(s[4]+d);return f.read(size)
        size=int.from_bytes(get("system_certificate_list_size",8),"little")
        if not 0<size<65536:raise ValueError("certificate size")
        blob=get("system_certificate_list",size)
    # Allow only one DER certificate and zero alignment padding. Fail closed otherwise.
    if blob[0]!=48:raise ValueError("not DER SEQUENCE")
    length=blob[1];start=2
    if length&128:
        n=length&127
        if not 1<=n<=4:raise ValueError("DER length")
        length=int.from_bytes(blob[2:2+n],"big");start+=n
    end=start+length
    if end>len(blob) or any(blob[end:]):raise ValueError("unexpected extra certificate data")
    return blob[:end]
def audit(build,install,output):
    release=(build/"include/config/kernel.release").read_text().strip()
    root=install/"lib/modules"/release
    public=(build/"certs/signing_key.x509").read_bytes()
    if embedded_certificate(build/"vmlinux")!=public:raise ValueError("signing certificate not identical to embedded certificate")
    paths=[]
    for line in (build/"modules.order").read_text().splitlines():
        if not line.endswith(".o"):raise ValueError("unexpected module order")
        rel=Path(line[:-2]+".ko")
        if rel.is_absolute() or ".." in rel.parts:raise ValueError("unsafe module path")
        paths.append(rel)
    if len(set(paths))!=len(paths) or not paths:raise ValueError("module inventory")
    actual={p.relative_to(root/"kernel") for p in (root/"kernel").rglob("*.ko")}
    if actual!=set(paths):raise ValueError("installed inventory mismatch")
    for name in ("modules.builtin","modules.builtin.modinfo"):
        if (build/name).read_bytes()!=(root/name).read_bytes():raise ValueError("builtin metadata mismatch")
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        t=Path(tmp);cert=t/"cert.pem"
        cert.write_bytes(subprocess.check_output(["openssl","x509","-inform","DER","-outform","PEM"],input=public))
        for rel in paths:
            raw=(build/rel).read_bytes();signed=(root/"kernel"/rel).read_bytes()
            payload,sig=split_signature(signed)
            if payload!=raw:raise ValueError("signed payload differs: "+str(rel))
            (t/"payload").write_bytes(payload);(t/"sig").write_bytes(sig)
            subprocess.run(["openssl","cms","-verify","-binary","-inform","DER","-in",str(t/"sig"),"-content",str(t/"payload"),"-certfile",str(cert),"-nointern","-CAfile",str(cert),"-purpose","any","-out","/dev/null"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            rows.append({"path":str(rel),"raw_sha256":sha(raw),"signed_sha256":sha(signed),"signature_verified":True})
    report={"stage":"K009.8.1.4","release":release,"certificate_sha256":sha(public),"module_count":len(rows),"modules":rows,"builtin_sha256":{n:sha((build/n).read_bytes()) for n in ("modules.builtin","modules.builtin.modinfo")},"runtime_verified":False,"flash_ready":False}
    output.write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--build",type=Path,required=True);p.add_argument("--install",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();audit(a.build,a.install,a.output)
