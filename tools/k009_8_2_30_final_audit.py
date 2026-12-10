#!/usr/bin/env python3
"""Pinned cumulative patch audit. PASS means evidence collected, never flash approval."""
import hashlib,json,pathlib,re,subprocess,sys
root=pathlib.Path(sys.argv[1]).resolve()
manifest=pathlib.Path(sys.argv[2]).resolve()
out=pathlib.Path(sys.argv[3]).resolve()
out.mkdir(parents=True,exist_ok=True)
m=json.loads(manifest.read_text())
def git(*a):
    return subprocess.check_output(['git','-C',str(root),*map(str,a)],text=True).strip()
def blob(p): return git('hash-object',p)
def read(p): return (root/p).read_text()
def fn(s,n):
    a=re.search(r'^(?:static )?(?:inline )?(?:[a-zA-Z_][a-zA-Z_0-9 ]*\s+)'+re.escape(n)+r'\([^;]*?\)\n\{',s,re.M)
    if not a: raise AssertionError(n)
    return s[a.start():s.index('\n}',a.end())+2]
core=read('drivers/ufs/core/ufshcd.c')
qcom=read('drivers/ufs/host/ufs-qcom.c')
hdr=read('drivers/ufs/host/ufs-qcom.h')
assert len(m['patches'])==26
expected=sorted(x['path'] for x in m['sources'])
actual=sorted(git('diff','--cached','--name-only').splitlines())
assert actual==expected,(actual,expected)
assert not git('diff','--name-only')
assert 'EXPORT_SYMBOL_GPL(ufshcd_hold);' in core
assert 'ufshcd_hold_checked(hba)' in fn(core,'ufshcd_queuecommand')
assert 'struct freq_qos_request min_req;' in hdr
assert 'per_cpu(qos_min_req' not in qcom
assert 'cpuhp_setup_state_multi(' in qcom
assert 'ufs_qcom_qos_teardown(host);' in fn(qcom,'ufs_qcom_exit')
assert 'ufs_qcom_unregister_esi_hotplug(host);' in fn(qcom,'ufs_qcom_remove')
assert 'ufs_qcom_clear_host_ptr(host);' in fn(qcom,'ufs_qcom_exit')
items=[]
def evidence(id,priority,source,n,pattern,reason,gate):
    s=read(source)
    f=fn(s,n)
    matches=list(re.finditer(pattern,f,re.M))
    if not matches: raise AssertionError('audit evidence missing: '+id)
    offset=s.index(f)
    lines=[{'line':s.count('\n',0,offset+x.start())+1,'text':x.group(0)} for x in matches]
    items.append(dict(id=id,priority=priority,source=source,function=n,evidence=lines,reason=reason,gate=gate))
C='drivers/ufs/core/ufshcd.c'
Q='drivers/ufs/host/ufs-qcom.c'
evidence('UFS-01','P0',C,'ufshcd_hold_internal',r'flush_work\(&hba->clk_gating.ungate_work\);','Legacy void hold has no propagated failure; checked flush is not a wall-clock deadline. Permanent ungate failure can block legacy callers.','No device test until bounded recovery / caller contract reviewed.')
evidence('UFS-02','P0',C,'ufshcd_setup_clocks',r'ufshcd_vops_setup_clocks\(hba, on, POST_CHANGE\);\s*if \(ret\)\s*return ret;','POST failure returns without generic transactional rollback.','No device test until provider and core recovery reviewed.')
evidence('UFS-03','P0',C,'ufshcd_setup_clocks',r'hba->clk_gating.state = CLKS_ON;','Core publishes CLKS_ON before worker completes Hibern8 exit. Checked admission flushes; legacy caller may observe intermediate state.','No device test until concurrency/readiness contract reviewed.')
evidence('UFS-04','P0',C,'ufshcd_send_uic_cmd',r'ufshcd_hold\(hba\);','UIC still uses legacy void hold. EH, PM and task management require distinct recovery contracts.','No device test until caller audit.')
evidence('UFS-05','P1',C,'ufshcd_suspend',r'ufshcd_hba_vreg_set_lpm\(hba\);','HBA LPM result not consumed in core suspend path.','PM error-path review.')
evidence('QCOM-01','P1',Q,'ufs_qcom_resume',r'ufs_qcom_qos_barrier\(host, false, -1, false\);','Vendor resume success precedes final core link/device resume; QoS admission is not a complete PM barrier.','Kernel PM review.')
evidence('QCOM-02','P1',Q,'ufs_qcom_qos_teardown',r'Frequency QoS removal failed; retaining request storage','Retaining storage avoids immediate free but ownership/retry and cpu_info reclamation remain unresolved.','Teardown lifetime review.')
evidence('QCOM-03','P1',Q,'ufs_qcom_unregister_esi_hotplug',r'cpuhp_state_remove_instance_nocalls\(','CPUHP instance lifetime improved; actual lock ordering and concurrent ESI configuration/removal not proven by host mocks.','Kernel concurrency review.')
evidence('QCOM-04','P1',Q,'ufs_qcom_register_hooks',r'register_trace_android_vh_ufs_[a-z_]+\(','Vendor hooks registered; audit global hook ownership/unregister on module teardown before declaring removal safe.','Module lifetime review.')
evidence('QCOM-05','P1',Q,'ufs_qcom_clk_scale_notify',r'ufs_qcom_icc_update_bw\(host\);','Clock scale path still discards ICC return; separate from checked setup_clocks.','Clock scaling error-path review.')
report={'stage':m['stage'],'donor':m['donor_sha'],'patch_count':len(m['patches']),'changed_source_count':len(actual),'patched_blobs':{p:blob(p) for p in actual},'findings':items,'review_status':'AUDIT_COMPLETE_WITH_HOLD','compile_review_candidate_allowed':True,'arm64_compiled':False,'kernel_concurrency_verified':False,'userdata_compatibility_verified':False,'flash_ready':False}
(out/'audit.json').write_text(json.dumps(report,indent=2)+'\n')
lines=['# K009.8.2.30 cumulative source audit','','26 patches applied; 14 expected source files modified.','AUDIT_COMPLETE_WITH_HOLD — compilation review only, NOT FLASHABLE.','']
for x in items:
    lines.extend([f"## {x['id']} {x['priority']}",x['reason'],x['gate'],f"{x['source']}::{x['function']}",*[f"  L{e['line']}: {e['text']}" for e in x['evidence']],''])
lines.extend(['## Hardware / ABI gates','Full ARM64 build, module CRC/signature review and DT/DTBO validation are pending.','HWKM/ICE hardware readiness, wrapped-key and userdata compatibility remain unverified.','Do not flash any artifact from this audit.'])
(out/'audit.md').write_text('\n'.join(lines)+'\n')
print('\n'.join(lines))
print('26-patch cumulative audit PASS; 10 open findings; NOT FLASHABLE')
