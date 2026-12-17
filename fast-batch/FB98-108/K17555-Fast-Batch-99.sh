#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
K=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch99-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$K" "$B" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 8 "$OUT/run.log"; exit 1; }
import pathlib,sys,tarfile,json,re,hashlib
base,k,b,out=map(pathlib.Path,sys.argv[1:])
def save(name,v): (out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(name):
    batch='K17555-fast-batch98-reports-iHn209ZR'
    p=base/batch/name
    if p.is_file(): return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>16*1024*1024: raise ValueError(name)
        return t.extractfile(m).read()
old=json.loads(prior('summary.json'))
if old.get('archive_comparison')!='PASS' or not old.get('source_scan_complete'):
    raise ValueError('FB98 baseline incomplete')
d=json.loads(prior('dt-power-comparison.json'))
n=d['native']['nodes']
gcc=n['/soc/clock-controller@100000']
gdsc=n['/soc/qcom,gdsc@177004']
host=n['/soc/ufshc@1d84000']
smmu=n['/soc/apps-smmu@15000000']
cfgpath=b/'.config'
if not cfgpath.is_file(): raise FileNotFoundError(cfgpath)
config={}
for line in cfgpath.read_text().splitlines():
    m=re.match(r'(CONFIG_\w+)=(.*)',line)
    if m: config[m[1]]=m[2]
    m=re.match(r'# (CONFIG_\w+) is not set',line)
    if m: config[m[1]]='n'
def source(rel):
    p=k/rel
    if not p.is_file(): raise FileNotFoundError(p)
    return p.read_text(errors='replace')
def cfg(v): return config.get(v,'UNSET')
def entries(make, obj):
    return [dict(symbol=m[1],state=cfg(m[1])) for line in make.splitlines()
            if (m:=re.search(r'obj-\$\((CONFIG_\w+)\)\s*\+=\s*([^#]+)',line))
            and obj in m[2].split()]
def artifact(rel):
    path=b/rel
    return {'path':str(path),'exists':path.is_file(),'size':path.stat().st_size if path.is_file() else None}
def context(rel,rx,pad=6):
    lines=source(rel).splitlines()
    hit=[i for i,l in enumerate(lines) if re.search(rx,l)]
    keep={j for i in hit for j in range(max(0,i-pad),min(len(lines),i+pad+1))}
    return '\n'.join(f'{rel}:{i+1}: {lines[i]}' for i in sorted(keep))+'\n'
make=source('drivers/clk/qcom/Makefile')
sc=source('drivers/clk/qcom/gcc-sc7280.c')
legacy=source('drivers/clk/qcom/gdsc-regulator.c')
yupik=source('drivers/clk/qcom/gcc-yupik.c')
prop=source('drivers/of/property.c')
ufs=source('drivers/ufs/host/ufshcd-pltfrm.c')
block=re.search(r'static\s+struct\s+gdsc\s+gcc_ufs_phy_gdsc\s*=\s*\{(.*?)\n\};',sc,re.S)
offset=re.search(r'\.gdscr\s*=\s*(0x[0-9a-fA-F]+)',block[1]) if block else None
if not offset: raise ValueError('SC7280 GDSC definition not found')
addr=int(gcc['reg'][0],16)+int(offset[1],16)
legacy_addr=int(gdsc['reg'][0],16)
if addr!=legacy_addr or addr!=0x177004: raise ValueError('GDSC address differs from FB98')
mapping=bool(re.search(r'\[GCC_UFS_PHY_GDSC\]\s*=\s*&gcc_ufs_phy_gdsc',sc))
sc_cfg=entries(make,'gcc-sc7280.o')
legacy_cfg=entries(make,'gdsc-regulator.o')
def enabled(items): return any(i['state'] in ('y','m') for i in items)
def builtin(items): return any(i['state']=='y' for i in items)
legacy_match=bool(re.search(r'\.compatible\s*=\s*"qcom,gdsc"',legacy))
gcc_match=bool(re.search(r'\.compatible\s*=\s*"qcom,gcc-sc7280"',sc))
active=lambda v: v.get('status') in (None,['ok'],['okay'])
dual_possible=enabled(sc_cfg) and enabled(legacy_cfg) and mapping and legacy_match and gcc_match and active(gcc) and active(gdsc)
details={'register':hex(addr),'gcc_base':gcc['reg'][0],'gcc_offset':offset[1],
         'legacy_register':gdsc['reg'][0],'same_register':True,
         'sc7280_mapping_present':mapping,'sc7280_dt_match':gcc_match,
         'legacy_dt_match':legacy_match,'gcc_dt_enabled':active(gcc),'legacy_dt_enabled':active(gdsc),
         'sc7280_config':sc_cfg,'legacy_config':legacy_cfg,
         'sc7280_builtin':builtin(sc_cfg),'legacy_builtin':builtin(legacy_cfg),
         'both_configured_and_dt_enabled':dual_possible,
         'config_mapping_complete':bool(sc_cfg and legacy_cfg),
         'runtime_ownership_verified':False}
save('gdsc-ownership.json',details)
refs={'ufs_hba_supply':host.get('vdd-hba-supply'),'dependency':host.get('depends-on-supply'),
      'iommus':host.get('iommus'),'power_domains':host.get('power-domains'),
      'smmu_compatible':smmu.get('compatible'),'smmu_status':smmu.get('status'),
      'of_regulator_suffix_found':bool(re.search(r'DEFINE_\w*PROP\w*\s*\(\s*regulators\s*,\s*"-supply"',prop)),
      'of_regulator_supplier_registered':bool(re.search(r'\.parse_prop\s*=\s*parse_regulators',prop)),
      'ufs_vdd_hba_parse_found':bool(re.search(r'ufshcd_populate_vreg\s*\([^;]*"vdd-hba"',ufs)),
      'runtime_probe_order_verified':False}
save('probe-order.json',refs)
symbols={i['symbol'] for i in sc_cfg+legacy_cfg}
symbols.update(key for key in config if re.search(r'GDSC|SC7280|YUPIK|UFS|SMMU|IOMMU|PM_GENERIC_DOMAINS|FW_DEVLINK|REGULATOR',key))
save('kernel-config.json',dict(sorted((s,cfg(s)) for s in symbols)))
save('build-artifacts.json',{'config_sha256':hashlib.sha256(cfgpath.read_bytes()).hexdigest(),
    'files':[artifact(rel) for rel in ('vmlinux','arch/arm64/boot/Image','modules.builtin','modules.order','drivers/clk/qcom/gcc-sc7280.o','drivers/clk/qcom/gdsc-regulator.o','drivers/clk/qcom/gcc-yupik.o','drivers/clk/qcom/gcc-sc7280.ko','drivers/clk/qcom/gdsc-regulator.ko')]})
with (out/'build-registration.txt').open('w') as f:
    for rel in ('modules.builtin','modules.order'):
        p=b/rel
        if p.is_file():
            for line in p.read_text(errors='replace').splitlines():
                if re.search(r'gdsc-regulator|gcc-sc7280|gcc-yupik|ufs|smmu',line): f.write(f'{rel}: {line}\n')
    for rel in ('drivers/clk/qcom/Makefile','drivers/clk/qcom/Kconfig'):
        f.write(context(rel,r'gdsc-regulator|gcc-sc7280|gcc-yupik|GDSC|SC7280|YUPIK',3))
evidence={
 'power-registration.txt':[
 ('drivers/clk/qcom/gcc-sc7280.c',r'gcc_ufs_phy_gdsc|GCC_UFS_PHY_GDSC|qcom,gcc-sc7280|qcom_cc_(really_)?probe|\.gdscs\s*='),
 ('drivers/clk/qcom/gdsc-regulator.c',r'qcom,gdsc|gdsc_probe|devm_regulator_register|regulator_register|platform_driver|devm_ioremap_resource|devm_platform_ioremap_resource|support-hw-trigger|retain-regs'),
 ('drivers/clk/qcom/common.c',r'gdsc_register|\.gdscs|->gdscs'),
 ('drivers/clk/qcom/gdsc.c',r'gdsc_register|gdsc_init\(|gdsc_enable\(|gdsc_disable\(|pm_genpd_init|of_genpd_add_provider')
 ],
 'probe-registration.txt':[
 ('drivers/of/property.c',r'parse_regulators|"\-supply"|parse_iommus|fw_devlink|supplier_bindings'),
 ('drivers/base/core.c',r'fw_devlink.*(supplier|link|probe)|device_links_check_suppliers'),
 ('drivers/ufs/host/ufshcd-pltfrm.c',r'vdd-hba|ufshcd_parse_regulator_info|ufshcd_pltfrm_init|EPROBE_DEFER|ufshcd_init\('),
 ('drivers/ufs/host/ufs-qcom.c',r'ufs_qcom_probe|ufshcd_pltfrm_init|EPROBE_DEFER'),
 ('drivers/iommu/arm/arm-smmu/arm-smmu.c',r'qsmmu-v500|arm_smmu_device_probe|iommu_device_register|EPROBE_DEFER'),
 ('arch/arm64/boot/dts/vendor/qcom/yupik.dtsi',r'depends-on-supply|iommus = <&apps_smmu 0x80|gcc_ufs_phy_gdsc')
 ]}
missing=[]
for filename,queries in evidence.items():
    with (out/filename).open('w') as f:
        for rel,rx in queries:
            if not (k/rel).is_file():
                missing.append(rel); f.write(f'MISSING: {rel}\n'); continue
            f.write(context(rel,rx))
summary={'baseline':'FB98','register_match':'PASS','configured_dual_owner_risk':dual_possible if details['config_mapping_complete'] else None,
         'config_mapping_complete':details['config_mapping_complete'],'missing_evidence_files':missing,
         'source_changes':0,'build_performed':False,'runtime_ownership_verified':False,
         'probe_order_verified':False,'flash_ready':False,
         'next_action':'Review active drivers and their registration paths before selecting one owner; retain SMMU and all dependencies until verified.'}
save('summary.json',summary)
(out/'status').write_text('STATIC OWNERSHIP AUDIT COMPLETE; RUNTIME REVIEW REQUIRED; NOT FLASHABLE\n')
print('FB99: register match PASS; configured dual owner risk:',summary['configured_dual_owner_risk'])
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
