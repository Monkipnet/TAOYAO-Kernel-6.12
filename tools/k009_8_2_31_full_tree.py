#!/usr/bin/env python3
"""Apply audited patches to full donor, and inventory source-level dependencies."""
import pathlib,subprocess,json,sys,re,hashlib
root=pathlib.Path(sys.argv[1]).resolve()
manifest=pathlib.Path(sys.argv[2]).resolve()
out=pathlib.Path(sys.argv[3]).resolve()
workspace=manifest.parent.parent
out.mkdir(parents=True,exist_ok=True)
m=json.loads(manifest.read_text())
def git(*a):
    return subprocess.check_output(['git','-C',str(root),*map(str,a)],text=True).strip()
def run(*a): subprocess.run(['git','-C',str(root),*map(str,a)],check=True)
def blob(p): return git('hash-object',p)
assert git('rev-parse','HEAD')==m['donor_sha']
assert not git('status','--porcelain')
assert len(m['patches'])==26 and len(m['sources'])==14
for s in m['sources']: assert blob(s['path'])==s['blob'],s
for i,p in enumerate(m['patches'],1):
    f=workspace/p['path']
    assert f.name.startswith(f'{i:04d}-') and blob(f)==p['blob'],p
    run('apply','--index','--check',f)
    run('apply','--index',f)
    print('PASS patch',i,f.name,flush=True)
    if i==12:
        import shutil
        for src in m['sources']:
            p=workspace/'baseline12'/src['path']
            p.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(root/src['path'],p)
run('diff','--cached','--check')
run('diff','--exit-code')
expected=sorted(s['path'] for s in m['sources'])
assert sorted(git('diff','--cached','--name-only').splitlines())==expected
(out/'patched-source-tree.txt').write_text(git('write-tree')+'\n')
(out/'patch-series.sha256').write_text(''.join(hashlib.sha256((workspace/p['path']).read_bytes()).hexdigest()+'  '+p['path']+'\n' for p in m['patches']))
(out/'applied-patches.diff').write_bytes(subprocess.check_output(['git','-C',str(root),'diff','--cached','--binary']))
(out/'patch-stat-donor-baseline.txt').write_text(git('diff','--cached','--stat')+'\n')
# Compare export names in changed files only; CRC and binary signatures require ARM64.
exports=re.compile(r'\bEXPORT_SYMBOL(?:_[A-Z]+)*\s*\(\s*([A-Za-z_]\w*)\s*(?:,|\))')
removed=[]; added=[]
for path in expected:
    old=set(exports.findall(git('show','HEAD:'+path)))
    new=set(exports.findall((root/path).read_text()))
    removed.extend({'file':path,'symbol':n} for n in sorted(old-new))
    added.extend({'file':path,'symbol':n} for n in sorted(new-old))
assert not removed,removed
assert any(x['symbol']=='blk_crypto_reprogram_all_keys_checked' for x in added)
symbols=['ufshcd_hold','blk_crypto_reprogram_all_keys','blk_crypto_reprogram_all_keys_checked','qcom_hwkm_program_key','qcom_hwkm_invalidate_key','qcom_hwkm_derive_raw_secret_platform','qcom_hwkm_derive_raw_secret_with_ice','ufs_qcom_host','cpu_freq_info','qos_cpu_group','ufs_qcom_qos_req','cpuhp_setup_state_multi','cpuhp_state_add_instance_nocalls','cpuhp_state_remove_instance_nocalls','cpuhp_remove_multi_state']
refs={}
for sym in symbols:
    p=subprocess.run(['git','-C',str(root),'grep','-n','-I','-w',sym,'--','.'],text=True,stdout=subprocess.PIPE)
    assert p.returncode in (0,1),(sym,p.returncode)
    (out/f'refs-{sym}.txt').write_text(p.stdout)
    refs[sym]={'hits':len(p.stdout.splitlines()),'files':len(set(x.split(':',1)[0] for x in p.stdout.splitlines()))}
    assert refs[sym]['hits']>0,sym
config=(root/'arch/arm64/configs/taoyao_defconfig').read_text()
cfg=dict(re.findall(r'(?m)^(CONFIG_[A-Z0-9_]+)=(.*)$',config))
required={'ARCH_QCOM':'y','ARCH_YUPIK':'y','MODULES':'y','MODVERSIONS':'y','CFI_CLANG':'y','MODULE_SIG':'y','CPU_FREQ':'y','SCSI_UFSHCD':'y','SCSI_UFS_CRYPTO':'y','SCSI_UFS_QCOM':'m','SCSI_UFS_CRYPTO_QTI':'m','QTI_HW_KEY_MANAGER_V1':'m','BLK_INLINE_ENCRYPTION':'y','FS_ENCRYPTION':'y','FS_ENCRYPTION_INLINE_CRYPT':'y','DM_DEFAULT_KEY':'y','SECURITY_SELINUX':'y','RUST':'y','ASHMEM':'y','ANDROID_BINDER_IPC':'y','INTERCONNECT_QCOM_YUPIK':'m'}
for k,v in required.items():assert cfg.get('CONFIG_'+k)==v,(k,cfg.get('CONFIG_'+k),v)
assert not any(k.startswith(('CONFIG_KSU','CONFIG_KERNELSU','CONFIG_SUKISU','CONFIG_APATCH','CONFIG_MAGISK')) and v in ('y','m') for k,v in cfg.items())
# The pinned donor defconfig and both DT sources must remain untouched.
fixed={'arch/arm64/configs/taoyao_defconfig':'5f609062e1ad4a269f92fc59828900265d590902','arch/arm64/boot/dts/vendor/qcom/yupik-taoyao.dts':'6b30023f3747042ee18289c813b52e0eecdafefa','arch/arm64/boot/dts/vendor/qcom/taoyao-sm7325-overlay.dtso':'195ab88d41191e52ff12799b64d44fc9cec760b5','build.config.constants':'ee563d819174151436cb28fa8bcfa760cc49cdaf'}
for p,b in fixed.items():assert blob(p)==b,p
(out/'input.defconfig').write_text(config)
(out/'exports-source.json').write_text(json.dumps({'removed':removed,'added':added,'references':refs,'source_inventory_only':True,'binary_crc_verified':False},indent=2)+'\n')
(out/'integration.json').write_text(json.dumps({'stage':'K009.8.2.31','donor':m['donor_sha'],'tree':git('write-tree'),'patches':26,'changed_sources':14,'blobs':{p:blob(p) for p in expected},'input_config_checks':len(required),'defconfig_resolved':False,'new_exports':added,'removed_exports':removed,'source_reference_inventory':refs,'private_structure_changes':['cpu_freq_info','qos_cpu_group','ufs_qcom_host'],'arm64_compiled':False,'vendor_abi_verified':False,'audit_holds':10,'flash_ready':False},indent=2)+'\n')
print('26 full-tree patches PASS; 14 changed files; 21 input defconfig checks; ABI and flash HOLD')
