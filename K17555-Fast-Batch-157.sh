#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
BACKUP=${TAOYAO_BACKUP_ROOT:-/root/k9355-uz4tr4pw/K17555-FB157-CURRENT-PORT-BACKUP}
umask 077
mkdir -p "$BASE" "$BACKUP"
OUT=$(mktemp -d "$BASE/K17555-fast-batch157-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' >"$OUT/status"
python3 - "$BASE" "$OUT" "$BACKUP" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,subprocess,shutil,re,os,time,tempfile
base,out,backup=map(pathlib.Path,sys.argv[1:]);start=time.monotonic()
stems={148:'masIVmNE',153:'IVZwelSS',154:'U4Jhe7Fi',156:'PfSXpekt'}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def get(b,n='summary.json'):
 s=f'K17555-fast-batch{b}-reports-{stems[b]}';p=base/s/n
 if p.is_file():
  require(p.stat().st_size<=4*1024*1024,'oversized report')
  return json.loads(p.read_bytes())
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as f:
  m=f.getmember(s+'/'+n)
  require(m.isfile() and m.size<=4*1024*1024,'invalid report member')
  return json.load(f.extractfile(m))
def save(n,x):(out/n).write_text(json.dumps(x,indent=2)+'\n')
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
# Previous stock chain is closed. No archive discovery, rebuild, extraction
# or repeated stock AVB and DTBO analysis. User has no current-port ROM copy.
s=get(156);pair=get(153);old=get(154);capacity=get(148,'bootloader-readiness.json')
require(s['kernel_release']==pair['kernel_release']==old['kernel_release']=='6.12.96-taoyao' and s['stock_full_avb_payload_chain_pass'] and pair['signed_module_integrations']==58 and old['current_runtime_baseline_available'] and not pair['flash_ready'],'FB153/154/156 baseline incomplete')
limits={r['partition']:r['reported_partition_bytes'] for r in capacity['partition_sizes']}
require(backup.is_dir() and not backup.is_symlink(),'invalid backup directory')
def tool():
 v=os.environ.get('TAOYAO_ADB')
 if v:return str(pathlib.Path(v)) if pathlib.Path(v).is_file() else shutil.which(v)
 for root in ('/mnt/c/ADB/platform-tools','/mnt/d/ADB/platform-tools'):
  p=pathlib.Path(root)/'adb.exe'
  if p.is_file():return str(p)
 return shutil.which('adb')
def cmd(args,timeout=12):
 try:
  r=subprocess.run(args,input=b'',capture_output=True,timeout=timeout)
  return ('OK' if r.returncode==0 else 'FAILED',r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
 except subprocess.TimeoutExpired:return 'TIMEOUT','',''
 except OSError:return 'UNAVAILABLE','',''
def scrub(s):
 s=s.strip()
 return s if len(s)<=300 and re.fullmatch(r'[A-Za-z0-9._:/+ -]*',s) else None
def parse_hash(s):
 v=s.strip().split()
 return v[0].lower() if len(v)>=1 and re.fullmatch(r'[0-9a-fA-F]{64}',v[0]) else None
adb=tool();properties={};rows=[];mode='NONE';current_slot=None;identity=False;stable=False;notes=[]
if adb:
 status,so,se=cmd([adb,'devices'],15)
 devices=[]
 if status=='OK':
  for line in so.splitlines():
   p=line.split()
   if len(p)>=2 and p[1] in ('device','offline','unauthorized','recovery','sideload','bootloader'):devices.append((p[0],p[1]))
 if len(devices)==1:
  serial,state=devices[0];mode='ADB_'+state.upper()
  if state=='device':
   args=[adb,'-s',serial]
   def query(parts,timeout=12):
    status,so,se=cmd(args+['shell']+parts,timeout)
    return scrub(so) if status=='OK' else None
   def prop(k):return query(['getprop',k])
   for k in ('ro.product.device','ro.product.vendor.device','ro.product.system.device'):
    properties[k]=prop(k)
   identity=any((v or '').lower()=='taoyao' for v in properties.values())
   if identity:
    for k in ('ro.boot.slot_suffix','ro.boot.slot','ro.build.fingerprint','ro.system.build.fingerprint','ro.vendor.build.fingerprint','ro.bootimage.build.fingerprint','ro.build.version.release','ro.boot.vbmeta.digest','ro.boot.vbmeta.hash_alg','ro.boot.verifiedbootstate','ro.boot.vbmeta.device_state','sys.boot_completed'):
     properties[k]=prop(k)
    properties['kernel_release']=query(['uname','-r'])
    suffix=properties['ro.boot.slot_suffix'];alt=properties['ro.boot.slot']
    if suffix in ('_a','_b') and (not alt or alt==suffix[1:]):
     current_slot=suffix[1:]
    if current_slot and properties['sys.boot_completed']=='1':
     # Limited to active-slot boot metadata: no userdata, metadata encryption
     # partition, /data, keys, super or any permission escalation.
     required=('boot','vendor_boot','dtbo','vbmeta','vbmeta_system')
     optional=('init_boot','vendor_kernel_boot')
     dest=backup/out.name
     require(not dest.exists(),'backup destination exists')
     dest.mkdir(mode=0o700)
     for name in required+optional:
      part=name+'_'+current_slot;remote='/dev/block/by-name/'+part
      r={'partition':part,'required_for_boot_pair_backup':name in required,'status':'UNAVAILABLE','device_bytes':None,'sha256':None,'local_path':None}
      rows.append(r)
      # Do not try another path, switch slot, start su or change permissions.
      status,_,_=cmd(args+['shell','test','-e',remote])
      if status!='OK':
       r['status']='ABSENT_OR_INACCESSIBLE';continue
      status,_,_=cmd(args+['shell','test','-r',remote])
      if status!='OK':
       r['status']='READ_ACCESS_DENIED_OR_UNAVAILABLE';continue
      val=query(['blockdev','--getsize64',remote])
      if not val or not val.isdecimal():
       r['status']='SIZE_UNAVAILABLE';continue
      size=int(val);r['device_bytes']=size
      max_size=512*1024**2 if name in ('boot','vendor_boot','init_boot','vendor_kernel_boot') else 64*1024**2
      if not 0<size<=max_size or (name in ('boot','vendor_boot') and size!=limits.get(part)):
       r['status']='SIZE_OUTSIDE_EXPECTED_RANGE';continue
      if shutil.disk_usage(dest).free<size+64*1024**2:
       r['status']='INSUFFICIENT_LOCAL_SPACE';continue
      # Hash only the selected boot-related block device using existing access.
      status,so,se=cmd(args+['shell','sha256sum',remote],120)
      expected=parse_hash(so) if status=='OK' else None
      if not expected:
       r['status']='DEVICE_HASH_UNAVAILABLE';continue
      tmp=dest/('.'+part+'.part');target=dest/(part+'.img')
      require(not tmp.exists() and not target.exists(),'backup destination already exists')
      try:
       # Binary stream directly into a private WSL file, never via a
       # PowerShell text pipeline. No image bytes in the report archive.
       with tmp.open('xb') as f:
        try:rr=subprocess.run(args+['exec-out','cat',remote],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.PIPE,timeout=180)
        except (OSError,subprocess.TimeoutExpired):
         r['status']='TRANSFER_UNAVAILABLE_OR_TIMEOUT';continue
       if rr.returncode!=0 or tmp.stat().st_size!=size:
        r['status']='TRANSFER_FAILED_OR_SHORT';continue
       local=digest(tmp)
       if local!=expected:
        r['status']='TRANSFER_HASH_MISMATCH';continue
       check,so,se=cmd(args+['shell','sha256sum',remote],120)
       if check!='OK' or parse_hash(so)!=expected:
        r['status']='DEVICE_CONTENT_CHANGED_OR_HASH_UNAVAILABLE';continue
       os.link(tmp,target)
       r.update(status='EXACT_READBACK_MATCH',sha256=local,local_path=str(target))
      finally:
       if tmp.exists():tmp.unlink()
     stable=bool(properties['ro.build.fingerprint'] and properties['kernel_release'] and prop('ro.boot.slot_suffix')==suffix and prop('ro.build.fingerprint')==properties['ro.build.fingerprint'] and query(['uname','-r'])==properties['kernel_release'])
     (dest/'backup-manifest.json').write_text(json.dumps({'current_slot_reported':current_slot,'build_fingerprint':properties['ro.build.fingerprint'],'kernel_release':properties['kernel_release'],'device_identity_stable':stable,'partition_backups':rows,'full_rom_backup':False,'restoration_tested':False,'note':'Read-only exact snapshots of accessible active-slot boot-related partitions. Not a complete Android ROM and not a flash authorization.'},indent=2)+'\n')
     if not any(r['status']=='EXACT_READBACK_MATCH' for r in rows):
      # Keep only report metadata; no empty backup image is presented.
      (dest/'backup-manifest.json').unlink();dest.rmdir()
    else:notes.append('Current Android not fully booted or active slot properties unavailable/conflicting.')
   else:notes.append('Reported target is not TAOYAO.')
  else:notes.append('ADB is not in normal authorized Android mode.')
 else:notes.append('Connect exactly one authorized TAOYAO device in the running Android system.')
else:notes.append('ADB tool unavailable.')
verified=[r for r in rows if r['status']=='EXACT_READBACK_MATCH']
required_rows=[r for r in rows if r['required_for_boot_pair_backup']]
required_pass=bool(stable and len(required_rows)==5 and all(r['status']=='EXACT_READBACK_MATCH' for r in required_rows))
if not required_pass:notes.append('Current port boot rollback set not fully captured. No permission escalation attempted.')
save('current-port-identity.json',{'device_mode':mode,'reported_taoyao_identity':identity,'current_slot_reported':current_slot,'properties':properties,'identity_stable_after_readback':stable,'stock_full_avb_chain_pass_from_fb156':True,'notes':notes})
save('boot-partition-backup.json',{'partition_results':rows,'verified_backup_count':len(verified),'required_active_slot_boot_metadata_backups_pass':required_pass,'optional_partition_absence_not_proven':True,'full_installed_rom_backup':False,'restore_verified':False,'backup_files_in_report':False})
summary={'kernel_release':'6.12.96-taoyao','stock_full_avb_chain_pass_from_fb156':True,'device_mode':mode,'reported_taoyao_identity':identity,'current_slot_reported':current_slot,'verified_backup_count':len(verified),'required_active_slot_boot_metadata_backups_pass':required_pass,'full_current_port_rom_backup':False,'current_port_recovery_verified':False,'candidate_avb_authenticated':False,'candidate_runtime_verified':False,'authenticated_development_boot_route_verified':False,'flash_ready':False,'device_writes':0,'privilege_escalation_attempted':False,'security_policy_changes':0,'build_performed':False,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text(('ACTIVE-SLOT BOOT METADATA COPIES VERIFIED' if required_pass else 'CURRENT PORT BACKUP INCOMPLETE')+'; FULL ROM AND RECOVERY UNVERIFIED; NOT FLASHABLE\n')
print(f'FB157: mode={mode}; slot={current_slot}; exact_backups={len(verified)}; required_boot_metadata={required_pass}; full_ROM=NO; candidate_AVB=UNVERIFIED')
if verified:print('LOCAL BACKUP: '+str(backup/out.name))
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
