#!/usr/bin/env python3
"""Bounded, allowlisted extraction of K009.1.6 artifacts; no execution of payloads."""
import argparse, hashlib, json, re, shutil, stat, subprocess, tarfile, tempfile, zipfile
from pathlib import Path
RAW='K009.1.6-6.12.96-taoyao-NOT-FLASHABLE.tar.zst'
SIGNED='K009.1.6-signed-module-install-NOT-FLASHABLE.tar.zst'
LIMIT=8*1024**3
REPORTS=('binary-manifest.json','signed-module-inventory.json','module-signing-public.x509','binary-package.sha256','signed-archive-files.txt','summary.json')
def require(ok,msg):
    if not ok: raise ValueError(msg)
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def safe(n):
    p=Path(n);require(n and not p.is_absolute() and '..' not in p.parts and p.as_posix()==n and '\\' not in n,'unsafe path '+n);return p
def unzip_selected(path,root,selected,expected_digest):
    require(digest(path)==expected_digest,'ZIP digest mismatch')
    root.mkdir()
    with zipfile.ZipFile(path) as z:
        entries=z.infolist();names=[i.filename for i in entries];require(len(names)==len(set(names)) and len(names)<20000,'invalid ZIP inventory')
        for i in entries:
            safe(i.filename.rstrip('/'));require(not stat.S_ISLNK(i.external_attr>>16),'ZIP symlink')
        require(set(selected)<=set(names),'missing ZIP members')
        for n in selected:
            i=z.getinfo(n);require(not i.is_dir() and i.file_size<=LIMIT,'invalid ZIP member size')
            p=root/safe(n);p.parent.mkdir(parents=True,exist_ok=True)
            with z.open(i) as src,p.open('xb') as dst:shutil.copyfileobj(src,dst)
def unpack_stream(stream,root,allowed):
    root.mkdir();seen=set();size=0
    with tarfile.open(fileobj=stream,mode='r|') as tar:
        for m in tar:
            n=m.name;p=safe(n);require(m.isfile() and n in allowed and n not in seen,'unexpected TAR member '+n)
            size+=m.size;require(size<=LIMIT and (allowed[n] is None or m.size==allowed[n]),'TAR size mismatch '+n)
            dst=root/p;dst.parent.mkdir(parents=True,exist_ok=True)
            with tar.extractfile(m) as src,dst.open('xb') as out:shutil.copyfileobj(src,out)
            seen.add(n)
    require(seen==set(allowed),'incomplete TAR inventory')
def unpack(path,root,allowed):
    with subprocess.Popen(['zstd','-dc',str(path)],stdout=subprocess.PIPE) as proc:
        try:unpack_stream(proc.stdout,root,allowed)
        except BaseException:proc.kill();raise
        require(proc.wait()==0,'zstd decode failed')
def prepare(report_zip,binary_zip,report_sha,binary_sha,out):
    out.mkdir();rep=out/'reports';bins=out/'archives'
    unzip_selected(report_zip,rep,REPORTS,report_sha);unzip_selected(binary_zip,bins,(RAW,SIGNED),binary_sha)
    checks={}
    for l in (rep/'binary-package.sha256').read_text().splitlines():
        h,n=l.split();require(re.fullmatch('[0-9a-f]{64}',h) and n in ('binaries/'+RAW,'binaries/'+SIGNED) and n not in checks,'unexpected checksum line');checks[n]=h
    require(len(checks)==2,'missing archive checksum')
    for n,h in checks.items():require(digest(bins/Path(n).name)==h,'inner archive digest mismatch')
    m=json.loads((rep/'binary-manifest.json').read_text());i=json.loads((rep/'signed-module-inventory.json').read_text());s=json.loads((rep/'summary.json').read_text())
    require(m['source_commit']=='3a368eee1e16fc9193cb7c29ddf35577b4849959' and m['kernelrelease']=='6.12.96-taoyao-K009.1.6','unexpected kernel identity')
    require(m['stage']=='K009.1.6' and s['stage']=='K009.1.6' and s['flash_ready'] is False and all(s[k] is True for k in ('hwkm_host_pass','hwkm_binary_pass','patch_application_pass','softdep_metadata_pass','static_checks','config_pass','full_build_pass','binary_package_pass','signed_install_pass')),'build gates incomplete')
    files=m['files'];require(0<len(files)<20000,'raw inventory size');raw={n:r['bytes'] for n,r in files.items()}
    mods={'kernel/'+n for n in files if n.endswith('.ko')};require(len(mods)==m['module_count']==i['module_count'],'module count mismatch')
    names=(rep/'signed-archive-files.txt').read_text().splitlines();require(len(names)==len(set(names)) and len(names)<20000 and mods<=set(names),'signed inventory invalid')
    require({'modules.builtin','modules.builtin.modinfo'}<=set(names) and all(n in mods or (n.startswith('modules.') and '/' not in n) for n in names),'unexpected signed archive members')
    unpack(bins/RAW,out/'raw',raw);unpack(bins/SIGNED,out/'signed',{n:None for n in names})
    return {'stage':'K009.8.2.13','report_zip_sha256':report_sha,'binary_zip_sha256':binary_sha,'inner_archive_sha256':checks,'raw_files':len(raw),'signed_files':len(names),'signature_verified':False,'flash_ready':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--report-zip',type=Path,required=True);p.add_argument('--binary-zip',type=Path,required=True);p.add_argument('--report-sha',required=True);p.add_argument('--binary-sha',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();r=prepare(a.report_zip,a.binary_zip,a.report_sha,a.binary_sha,a.out);(a.out/'extraction.json').write_text(json.dumps(r,indent=2)+'\n')
