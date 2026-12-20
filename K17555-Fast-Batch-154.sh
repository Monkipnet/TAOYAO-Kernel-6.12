#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
umask 077
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch154-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' >"$OUT/status"
python3 - "$BASE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,subprocess,shutil,re,os,time
base,out=map(pathlib.Path,sys.argv[1:]);start=time.monotonic()
stems={148:'masIVmNE',149:'xpkKiTWn',153:'IVZwelSS'}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def get(b,n):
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
# Rely on completed static FB153 checks; no rebuild/re-sign/repack/DTBO review.
s=get(153,'summary.json');pair=get(153,'final-signed-pair.json')
require(s['kernel_release']==pair['kernel_release']=='6.12.96-taoyao' and s['signed_module_integrations']==pair['module_signature_verifications']==58 and s['cryptographic_signature_checks_pass'] and s['vendor_boot_reassembled'] and s['boot_unchanged'] and s['stock_fstab_exact'] and not s['flash_ready'],'FB153 static baseline incomplete')
images={pathlib.Path(x['path']).name:x for x in pair['images']}
require(len(pair['images'])==2 and set(images)=={'boot.NOT-FLASHABLE.img','vendor_boot.NOT-FLASHABLE.img'},'invalid FB153 image inventory')
for name,r in images.items():
 p=pathlib.Path(r['path'])
 require(p.is_file() and p.stat().st_size==r['bytes'] and digest(p)==r['sha256'],'FB153 image changed: '+name)
old=get(148,'bootloader-readiness.json');avb=get(149,'summary.json')
require(old['device_product_identity_match'] and old['properties']['product']=='taoyao','prior hardware report incomplete')
save('prior-evidence.json',{'kernel_release':s['kernel_release'],'pair_identity_pass':True,'modules_previously_verified':58,'historical_bootloader':old['properties'],'stock_payload_matches':avb['stock_avb_payload_matches'],'stock_chain_tool_pass':avb['stock_chain_tool_pass'],'candidate_avb_authenticated':False,'candidate_device_trust_verified':False})
# Only read-only queries against one owner-connected device in its existing mode.
# No calls to reboot, boot, flash, erase, set_active, root, remount, unlock,
# change verification state or read private files/partitions.
def tool(var,win,linux):
 v=os.environ.get(var)
 if v:return str(pathlib.Path(v)) if pathlib.Path(v).is_file() else shutil.which(v)
 for root in ('/mnt/c/ADB/platform-tools','/mnt/d/ADB/platform-tools'):
  p=pathlib.Path(root)/win
  if p.is_file():return str(p)
 return shutil.which(linux)
def command(argv,timeout=12):
 try:
  r=subprocess.run(argv,input=b'',capture_output=True,timeout=timeout)
  return ('OK' if r.returncode==0 else 'FAILED',r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
 except subprocess.TimeoutExpired:return 'TIMEOUT','',''
 except OSError:return 'UNAVAILABLE','',''
def scrub(s):
 s=s.strip()
 return s if len(s)<=160 and re.fullmatch(r'[A-Za-z0-9._:/+ -]*',s) else None
def scan(t,kind):
 if not t:return 'TOOL_UNAVAILABLE',[]
 status,so,se=command([t,'devices'],15)
 if status!='OK':return status,[]
 rows=[]
 for line in so.splitlines():
  p=line.split()
  if len(p)>=2 and p[1] in (('fastboot',) if kind=='fastboot' else ('device','offline','unauthorized','recovery','sideload','bootloader','rescue')):
   rows.append((p[0],p[1]))
 return 'OK',rows
adb=tool('TAOYAO_ADB','adb.exe','adb');fb=tool('TAOYAO_FASTBOOT','fastboot.exe','fastboot')
ast,ar=scan(adb,'adb');fst,fr=scan(fb,'fastboot')
mode='NONE';identity=False;properties={};runtime={};capacities=[];notes=[]
if len(ar)+len(fr)!=1:
 notes.append('No unique connected device. Connect only TAOYAO in its current Android or bootloader mode.')
elif fr:
 mode='FASTBOOT';serial=fr[0][0];args=[fb,'-s',serial]
 def var(k):
  status,so,se=command(args+['getvar',k])
  if status!='OK':return None
  for line in (so+'\n'+se).splitlines():
   m=re.match(r'^(?:\(bootloader\)\s*)?'+re.escape(k)+r':\s*(.*?)\s*$',line.strip())
   if m:return scrub(m[1])
  return None
 properties['product']=var('product')
 identity=(properties['product'] or '').lower()=='taoyao'
 if identity:
  for k in ('current-slot','slot-count','secure','unlocked','is-userspace','hw-revision','max-download-size'):
   properties[k]=var(k)
  for kind in ('boot','vendor_boot'):
   for slot in ('a','b'):
    key=kind+'_'+slot;val=var('partition-size:'+key)
    n=int(val,16 if val.lower().startswith('0x') else 10) if val and re.fullmatch(r'0[xX][0-9a-fA-F]+|[0-9]+',val) else None
    if n is not None and not 0<n<=2**40:n=None
    needed=images[kind+'.NOT-FLASHABLE.img']['bytes']
    capacities.append({'partition':key,'reported_bytes':n,'candidate_payload_bytes':needed,'fits':n>=needed if n is not None else None})
  notes.append('Fastboot getvar only: no supported authenticated pair boot route is established by these variables.')
 else:notes.append('Reported product is not TAOYAO; no further device queries.')
else:
 serial,state=ar[0];mode='ADB_'+state.upper()
 if state!='device':notes.append('ADB is not in normal authorized Android mode; runtime baseline not queried.')
 else:
  args=[adb,'-s',serial]
  def query(parts):
   status,so,se=command(args+['shell']+parts)
   return scrub(so) if status=='OK' else None
  for k in ('ro.product.device','ro.product.vendor.device','ro.product.system.device'):
   properties[k]=query(['getprop',k])
  identity=any((v or '').lower()=='taoyao' for v in properties.values())
  if identity:
   for k in ('ro.boot.hardware.sku','ro.boot.hwversion','ro.boot.dtb_idx','ro.boot.dtbo_idx','ro.boot.slot_suffix','ro.boot.verifiedbootstate','ro.boot.vbmeta.device_state','ro.boot.flash.locked','ro.boot.veritymode','ro.crypto.state','ro.crypto.type','ro.build.version.release','ro.build.version.sdk','sys.boot_completed'):
    properties[k]=query(['getprop',k])
   runtime={'kernel_release':query(['uname','-r']),'selinux_reported':query(['getenforce']),'user0_unlocked_reported':query(['cmd','user','is-user-unlocked','0']),'boot_completed_reported':properties['sys.boot_completed']=='1','encrypted_state_reported':properties['ro.crypto.state'],'encryption_type_reported':properties['ro.crypto.type']}
   # Public mount metadata only; retain only fstype and readonly indicator,
   # not sources, private paths or mount options.
   status,so,se=command(args+['shell','cat','/proc/mounts'])
   mounts=[]
   if status=='OK':
    for line in so.splitlines():
     p=line.split()
     if len(p)>=4 and p[1] in ('/','/system','/vendor','/data','/metadata'):
      mounts.append({'mountpoint':p[1],'filesystem':scrub(p[2]),'read_only':'ro' in p[3].split(',')})
   runtime['selected_mount_metadata']=mounts
   notes.append('Runtime evidence refers only to the OS currently running, not the FB153 candidate. Port properties are not hardware attestation.')
  else:notes.append('No TAOYAO device property reported; no further device queries.')
# No serial numbers, raw getvar-all, personal files or credentials in the archive.
device={'mode':mode,'adb_scan':ast,'fastboot_scan':fst,'adb_device_count':len(ar),'fastboot_device_count':len(fr),'reported_taoyao_identity':identity,'properties':properties,'runtime_current_os_only':runtime,'capacity_rows':capacities,'notes':notes}
save('device-current-readiness.json',device)
# Distinguish current observation from prior evidence. An unlocked state
# and a host fastboot boot command do not establish device-trusted AVB or
# support for loading the modified boot + vendor_boot pair.
current_unlocked=None
if identity and mode=='FASTBOOT' and properties.get('unlocked') in ('yes','no'):current_unlocked=properties['unlocked']=='yes'
elif identity and mode=='ADB_DEVICE':
 val=properties.get('ro.boot.vbmeta.device_state')
 if val in ('locked','unlocked'):current_unlocked=val=='unlocked'
current_capacity=bool(capacities and len(capacities)==4 and all(r['fits'] is True for r in capacities))
save('development-route.json',{'pair_identity_pass':True,'historical_bootloader_unlocked':old['properties'].get('unlocked')=='yes','current_bootloader_unlocked_reported':current_unlocked,'current_candidate_payload_fits_reported_capacity':current_capacity if capacities else None,'stock_avb_chain_tool_pass_from_fb149':avb['stock_chain_tool_pass'],'candidate_avb_authenticated':False,'device_trusted_authorization_verified':False,'device_supported_authenticated_pair_boot_route_verified':False,'candidate_runtime_verified':False,'rebuild_needed_to_repeat_static_checks':False,'required_evidence':'Model-specific supported authenticated development boot route or manufacturer-authorized signing/trust procedure for this exact boot/vendor_boot pair. No bootloader or security-policy change is inferred from unlocked state.','further_offline_rebuilds_required_before_route_review':False})
summary={'kernel_release':s['kernel_release'],'pair_identity_pass':True,'signed_modules_previously_verified':58,'device_mode':mode,'reported_taoyao_identity':identity,'current_bootloader_unlocked_reported':current_unlocked,'current_runtime_baseline_available':bool(runtime),'current_os_kernel':runtime.get('kernel_release'),'current_os_selinux_reported':runtime.get('selinux_reported'),'current_os_fbe_reported':runtime.get('encryption_type_reported')=='file' if runtime.get('encryption_type_reported') else None,'candidate_avb_authenticated':False,'authenticated_development_boot_route_verified':False,'candidate_runtime_verified':False,'flash_ready':False,'device_writes':0,'build_performed':False,'security_policy_changes':0,'elapsed_seconds':round(time.monotonic()-start,1),'blockers':['No confirmed device-trusted AVB authorization and supported development boot route for exact FB153 pair','Candidate runtime not tested']}
save('summary.json',summary)
(out/'status').write_text('STATIC BASELINE PASS; DEVELOPMENT BOOT ROUTE UNVERIFIED; NOT FLASHABLE\n')
print(f'FB154: pair=PASS; connected={mode}; reported_TAOYAO={identity}; unlocked={current_unlocked}; current_runtime_baseline={bool(runtime)}; authenticated_boot_route=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
