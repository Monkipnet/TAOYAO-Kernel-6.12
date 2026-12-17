#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
K=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB109-VALIDATION-NOT-FLASHABLE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch109-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$B" "$K" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,tarfile,json,hashlib,subprocess,re,shutil,time,tempfile,struct
base,b,k,stage,out=map(pathlib.Path,sys.argv[1:])
def save(name,v):(out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(batch,name):
    p=base/batch/name
    if p.is_file():return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>24*1024*1024:raise ValueError(name)
        return t.extractfile(m).read()
def j(batch,name):return json.loads(prior(batch,name))
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
def run(args):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    return p.returncode,p.stdout,p.stderr
def check(args):
    rc,s,e=run(args)
    if rc:raise RuntimeError(f'{args[0]} rc={rc}: {e.strip()}')
    return s.strip()
start=time.monotonic()
fb108='K17555-fast-batch108-reports-qm6rfBxM'
fb103='K17555-fast-batch103-reports-etBhAfXY'
fb101='K17555-fast-batch101-reports-yqXHhGg6'
fb100='K17555-fast-batch100-reports-BjBg7GUq'
last=j(fb108,'summary.json');full=j(fb103,'summary.json');build=j(fb101,'summary.json')
if last['missing_module_dependencies'] or last['module_cycles'] or not full['depmod_pass']:raise ValueError('FB108 baseline incomplete')
cfgbytes=(b/'.config').read_bytes()
if cfgbytes!=prior(fb100,'config.after') or digest(b/'arch/arm64/boot/Image')!=build['image_sha256'] or digest(b/'Module.symvers')!=build['module_symvers_sha256']:
    raise ValueError('Kernel artifacts changed since FB108')
cfg={}
for line in cfgbytes.decode().splitlines():
    m=re.match(r'(CONFIG_\w+)=(.*)',line)
    if m:cfg[m[1]]=m[2]
    m=re.match(r'# (CONFIG_\w+) is not set',line)
    if m:cfg[m[1]]='n'
release=last['kernel_release']
if not re.fullmatch(r'[A-Za-z0-9._+-]+',release):raise ValueError('Invalid release')
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
old=pathlib.Path(last['candidate'])/'primary-first-stage.NOT-FLASHABLE/lib/modules'
if not tree.is_dir() or not old.is_dir():raise FileNotFoundError('FB103/108 staging missing')
records=j(fb108,'native-first-stage-inventory.json');modules={r['module']:r for r in records}
if len(modules)!=last['first_stage_candidate_modules'] or len(modules)!=len(records):raise ValueError('FB108 inventory mismatch')
allabi={r['module']:r for r in j(fb101,'native-module-abi.json')}
graph={};paths={}
for line in (tree/'modules.dep').read_text().splitlines():
    left,sep,right=line.partition(':')
    if sep:graph[norm(left)]=[norm(x) for x in right.split()];paths[norm(left)]=left
builtin={norm(l) for l in (tree/'modules.builtin').read_text().splitlines() if l.strip()}
migration={r['stock']:r for r in j(fb108,'stock-to-native-migration.json')}
pending=last['pending_review']
# Check security feature configuration against the validated build without
# changing configuration, filesystem flags, key material, or device settings.
expected={'CONFIG_FS_ENCRYPTION':'y','CONFIG_FS_ENCRYPTION_INLINE_CRYPT':'y',
          'CONFIG_BLK_INLINE_ENCRYPTION':'y','CONFIG_SCSI_UFS_CRYPTO':'y','CONFIG_MMC_CRYPTO':'y',
          'CONFIG_SCSI_UFS_CRYPTO_QTI':'m','CONFIG_QCOM_INLINE_CRYPTO_ENGINE':'m','CONFIG_QTI_HW_KEY_MANAGER_V1':'m',
          'CONFIG_SECURITY_SELINUX':'y','CONFIG_DM_VERITY':'y','CONFIG_ARM_SMMU_DISABLE_BYPASS_BY_DEFAULT':'y',
          'CONFIG_MODVERSIONS':'y'}
config_review={s:{'expected':v,'actual':cfg.get(s,'UNSET'),'match':cfg.get(s)==v} for s,v in expected.items()}
config_pass=all(v['match'] for v in config_review.values())
save('security-config-review.json',config_review)
# Verify compiled module identities and dependency metadata. No runtime crypto
# operations or key-slot inspection is performed.
crypto_names=['ufs_qcom','ufshcd_crypto_qti','qcom_ice','hwkm','qcom_scm','cqhci']
crypto_modules={}
for n in crypto_names:
    rec=allabi.get(n);p=tree/paths[n] if n in paths else None
    valid=bool(rec and not rec['problems'] and p and p.is_file() and digest(p)==rec['sha256'])
    crypto_modules[n]={'present_in_FB108':n in modules,'abi_and_hash_match':valid,
        'dependencies':graph.get(n,[]),'crc_checks':rec['crc_checks'] if rec else 0}
crypto_pass=config_pass and all(v['abi_and_hash_match'] and v['present_in_FB108'] for v in crypto_modules.values())
save('storage-crypto-module-review.json',{'modules':crypto_modules,'static_pass':crypto_pass,
    'hardware_encryption_verified':False,'fbe_runtime_verified':False})
# Kbuild linkage evidence only, not key operation logic.
build_files=('drivers/mmc/host/Makefile','drivers/mmc/host/Kconfig','drivers/ufs/host/Makefile',
             'drivers/ufs/host/Kconfig','drivers/soc/qcom/Makefile','drivers/soc/qcom/Kconfig',
             'drivers/iommu/Makefile','drivers/iommu/Kconfig','drivers/power/reset/Makefile','drivers/power/reset/Kconfig',
             'drivers/clk/qcom/Makefile','drivers/regulator/Makefile','drivers/pinctrl/qcom/Makefile')
rx=re.compile(r'cqhci|ufs.*crypto|\bice\.o|qcom_ice|\bhwkm|iommu.logger|memory.dump|msm.poweroff|qbt.handler|rpmhpd|refgen|stub.regulator|clk.dummy|qpnp.power.on|pinctrl.msm|SDHCI_MSM',re.I)
evidence={}
for rel in build_files:
    p=k/rel
    if not p.is_file():continue
    hits=[{'line':i,'text':line.strip()} for i,line in enumerate(p.read_text(errors='replace').splitlines(),1) if rx.search(line)]
    if hits:evidence[rel]=hits
save('kbuild-linkage-evidence.json',evidence)
mmc_link=any('cqhci-crypto.o' in x['text'] and 'CONFIG_MMC_CRYPTO' in x['text'] for x in evidence.get('drivers/mmc/host/Makefile',[]))
# Check the actual active/disabled SDHCI state against the verified native FDT.
def parse_dt(d):
    magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
    if magic!=0xd00dfeed or total>len(d) or off+sz>total or strings+ss>total:raise ValueError('Invalid FDT')
    pos=off;stack=[];nodes={}
    while pos<off+sz:
        token=struct.unpack_from('>I',d,pos)[0];pos+=4
        if token==1:
            end=d.index(b'\0',pos,off+sz);stack.append(d[pos:end].decode());pos=(end+4)&~3;nodes['/'.join(stack) or '/']={}
        elif token==2:stack.pop()
        elif token==3:
            n,s=struct.unpack_from('>II',d,pos);pos+=8
            if s>=ss or pos+n>off+sz:raise ValueError('Invalid FDT property')
            end=d.index(b'\0',strings+s,strings+ss)
            key=d[strings+s:end].decode();nodes['/'.join(stack) or '/'][key]=d[pos:pos+n]
            pos=(pos+n+3)&~3
        elif token==4:continue
        elif token==9:
            if stack:raise ValueError('Unbalanced FDT')
            return nodes
        else:raise ValueError('Unknown FDT token')
    raise ValueError('Missing FDT end')
nodes=parse_dt(prior('K17555-fast-batch97-reports-q6mgyv5u','merged.NOT-FLASHABLE.dtb'))
sdhci=[{'path':p,'status':v.get('status',b'okay\0').decode(errors='replace').strip('\0')}
        for p,v in nodes.items() if p.rsplit('/',1)[-1].lower().startswith('sdhci@')]
save('sdhci-status-review.json',sdhci)
# Distinguish an unavailable legacy feature from a resolved dependency.
# Do not call an absent feature compatible solely because it is not in modules.dep.
legacy=[]
for n in pending:
    m=migration[n]
    incoming=[consumer for consumer in modules if n in graph.get(consumer,[])]
    r={'stock':n,'FB108_decision':m['decision'],'in_candidate':n in modules,
       'native_available':n in graph or n in builtin,'required_by_module_dependencies':incoming,
       'status':'REVIEW_REQUIRED'}
    if n=='cqhci':
        r.update(status='NATIVE_LINKAGE_PASS' if mmc_link and crypto_modules[n]['abi_and_hash_match'] else 'REVIEW_REQUIRED',
                 evidence='Native CQHCI object linkage + verified ABI')
    elif n in ('pinctrl_msm','stub_regulator') and n in modules:
        rec=allabi.get(n)
        if rec and not rec['problems'] and digest(tree/paths[n])==rec['sha256']:
            r.update(status='NATIVE_CANDIDATE_ABI_PASS',evidence='Native same-name module retained; runtime role remains unverified')
    elif n=='sdhci_msm':
        r.update(status='DISABLED_DT_REVIEW',evidence=sdhci)
    elif n in ('cqhci_crypto','cqhci_crypto_qti','crypto_qti_common','crypto_qti_hwkm'):
        r.update(status='NATIVE_CRYPTO_STATIC_REVIEW',native_chain_present=crypto_pass,
                 cqhci_crypto_linkage=mmc_link,
                 evidence='Native crypto support present; legacy exact behavior and hardware/FBE compatibility not proven')
    elif n in ('clk_dummy','rpmhpd','qpnp_power_on','refgen'):
        r.update(status='NATIVE_AVAILABLE_RUNTIME_SCOPE_REVIEW',evidence='No proven active DT match in FB108; retained in full 307-member module set')
    elif n=='msm_poweroff':
        r.update(status='POWER_RESET_IMPLEMENTATION_REVIEW',config_msm_poweroff=cfg.get('CONFIG_POWER_RESET_MSM','UNSET'),
                 config_qcom_pon=cfg.get('CONFIG_POWER_RESET_QCOM_PON','UNSET'),
                 evidence='Native power reset implementation requires DT/runtime verification')
    elif n=='iommu_logger':
        r.update(status='LEGACY_DIAGNOSTIC_FEATURE_REVIEW',config_logger=cfg.get('CONFIG_IOMMU_LOGGER','UNSET'),
                 evidence='No equivalent module established; IOMMU remains enabled')
    legacy.append(r)
save('legacy-closure-review.json',legacy)
# Revalidate the FB108 32-module subset against current native Module.symvers
# in a temporary standard layout. All artifacts remain offline.
hard_missing=[{'module':n,'dependency':d} for n in modules for d in graph.get(n,[]) if d not in modules and d not in builtin]
if hard_missing:save('missing-dependencies.json',hard_missing);raise ValueError('Incomplete FB108 hard dependency closure')
for tool in ('depmod','cp'):
    if not shutil.which(tool):raise RuntimeError('Missing tool '+tool)
checks=[]
with tempfile.TemporaryDirectory(prefix='fb109-depmod-',dir=stage) as tmp:
    root=pathlib.Path(tmp);dest=root/'lib/modules'/release;dest.mkdir(parents=True)
    for n,rec in modules.items():
        name=rec['file'];rel=pathlib.PurePosixPath(paths[n])
        if pathlib.Path(name).name!=name or rel.is_absolute() or '..' in rel.parts:raise ValueError('Unsafe module path')
        src=old/name;dst=dest/rel;dst.parent.mkdir(parents=True,exist_ok=True)
        check(['cp','--reflink=auto','-p',src,dst])
        if digest(dst)!=rec['sha256']:raise ValueError('FB108 module hash changed '+n)
    for name in ('modules.builtin','modules.builtin.modinfo'):
        if (tree/name).is_file():shutil.copy2(tree/name,dest/name)
    (dest/'modules.order').write_text('\n'.join(paths[n] for n in modules)+'\n')
    for name,opts in [('generate',[]),('versions',['-e','-E',str(b/'Module.symvers')]),
                      ('symbols',['-e','-F',str(b/'System.map')])]:
        if name=='symbols' and not (b/'System.map').is_file():
            checks.append({'name':name,'status':'SKIPPED','reason':'System.map missing'});continue
        rc,s,e=run(['depmod','-a','-b',str(root),*opts,release])
        (out/f'depmod-{name}.log').write_text(s+e)
        warnings=[x for x in (s+'\n'+e).splitlines() if re.search(r'unknown symbol|disagrees about version|needs unknown|error|invalid',x,re.I)]
        checks.append({'name':name,'returncode':rc,'diagnostics':warnings,'status':'PASS' if not rc and not warnings else 'FAIL'})
    save('depmod-checks.json',checks)
    if not (dest/'modules.dep').is_file():raise RuntimeError('Subset depmod failed to generate inventory')
    subset={}
    for line in (dest/'modules.dep').read_text().splitlines():
        l,sep,r=line.partition(':')
        if sep:subset[norm(l)]=[norm(x) for x in r.split()]
    subset_pass=set(subset)==set(modules) and not any(d not in modules and d not in builtin for deps in subset.values() for d in deps)
depmod_pass=subset_pass and all(x['status']=='PASS' for x in checks if x['status']!='SKIPPED')
static_resolved=[x['stock'] for x in legacy if x['status'] in ('NATIVE_LINKAGE_PASS','NATIVE_CANDIDATE_ABI_PASS')]
summary={'kernel_release':release,'first_stage_candidate':last['candidate'],
    'first_stage_candidate_modules':len(modules),'legacy_review_count':len(legacy),'abi_linkage_confirmed':static_resolved,
    'remaining_runtime_or_feature_review':[x['stock'] for x in legacy if x['stock'] not in static_resolved],
    'security_config_pass':config_pass,'storage_crypto_static_pass':crypto_pass,'cqhci_crypto_kbuild_linkage':mmc_link,
    'depmod_pass':depmod_pass,'depmod_checks':checks,'sdhci_dt_modified':False,'crypto_config_modified':False,
    'source_changes':0,'build_performed':False,'device_writes':0,'fbe_runtime_verified':False,
    'android_init_integrated':False,'complete_first_stage_verified':False,'flash_ready':False,
    'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('STATIC VALIDATION PASS' if crypto_pass and depmod_pass else 'STATIC VALIDATION REVIEW')+'; LEGACY/HARDWARE REVIEW; NOT FLASHABLE\n')
print(f"FB109: modules={len(modules)}; crypto/config={crypto_pass}; depmod={depmod_pass}; legacy ABI/linkage confirmed={len(static_resolved)}/{len(legacy)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
