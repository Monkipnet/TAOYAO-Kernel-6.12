#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB141-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch141-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn'}
def get(b,n):
 s=f'K17555-fast-batch{b}-reports-{stems[b]}'; p=base/s/n
 if p.is_file():
  if p.stat().st_size>24*1024*1024: raise ValueError('oversized report')
  return p.read_bytes()
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as t:
  m=t.getmember(s+'/'+n)
  if not m.isfile() or m.size>24*1024*1024: raise ValueError('invalid report member')
  return t.extractfile(m).read()
def j(b,n='summary.json'): return json.loads(get(b,n))
def save(n,x): (out/n).write_text(json.dumps(x,indent=2)+'\n')
def sha(x): return hashlib.sha256(x).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for x in iter(lambda:f.read(1024*1024),b''): h.update(x)
 return h.hexdigest()
fb101,fb140=j(101),j(140)
release=fb140['kernel_release']
if fb101['kernel_release']!=release or fb140['native_selector_exact_matches']!=1 or fb140['dtbo_status']!='TABLE_PARSED':raise ValueError('FB140 baseline incomplete')
if (build/'.config').read_bytes()!=get(100,'config.after') or digest(build/'arch/arm64/boot/Image')!=fb101['image_sha256'] or digest(build/'Module.symvers')!=fb101['module_symvers_sha256']:raise ValueError('compiled kernel baseline changed')
board=j(140,'dtb-board-selection-review.json');dtbo_report=j(140,'stock-dtbo-review.json');discovery=j(107,'vendor-boot-discovery.json')
refs=[x for x in discovery['candidates'] if x.get('stock_dtb_match')]
if len(refs)!=1:raise ValueError('ambiguous stock bundle reference')
stock=pathlib.Path(refs[0]['path']);dtbo=stock.parent/'dtbo.img'
if not dtbo.is_file() or digest(dtbo)!=dtbo_report['sha256']:raise ValueError('stock DTBO table changed')
sb=get(90,'stock-base.dtb');so=get(90,'stock-overlay.dtbo');sm=get(90,'stock-merged.dtb')
nb=get(97,'base.dtb');no=get(97,'overlay.dtbo');nm=get(97,'merged.NOT-FLASHABLE.dtb')
hashes=j(98,'input-sha256.json')
if sha(sb)!=board['historical_stock_reference_sha256'] or sha(sm)!=hashes['stock'] or sha(nm)!=hashes['native'] or sha(nm)!=board['native_sha256']:raise ValueError('DTB experiment identity changed')
matches=[r['index'] for r in dtbo_report['entries'] if r['sha256']==sha(so)]
if len(matches)!=1:raise ValueError('historical stock overlay is not uniquely identified by hash')
stock_index=matches[0];base_index=board['exact_native_selector_matches'][0]
def nodes(d):
 if len(d)<40:raise ValueError('truncated FDT')
 magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
 if magic!=0xd00dfeed or not 40<=total<=len(d) or off+sz>total or strings+ss>total:raise ValueError('invalid FDT header')
 pos=off;stack=[];outnodes={}
 while pos<off+sz:
  if pos+4>off+sz:raise ValueError('truncated FDT token')
  tok=struct.unpack_from('>I',d,pos)[0];pos+=4
  if tok==1:
   e=d.index(b'\0',pos,off+sz);stack.append(d[pos:e].decode());pos=(e+4)&~3
   name='/'.join(stack) or '/'
   if name in outnodes:raise ValueError('duplicate FDT node')
   outnodes[name]={}
  elif tok==2:
   if not stack:raise ValueError('unbalanced node')
   stack.pop()
  elif tok==3:
   if not stack or pos+8>off+sz:raise ValueError('invalid FDT prop')
   n,s=struct.unpack_from('>II',d,pos);pos+=8
   if s>=ss or pos+n>off+sz:raise ValueError('invalid FDT property range')
   e=d.index(b'\0',strings+s,strings+ss);k=d[strings+s:e].decode()
   outnodes['/'.join(stack) or '/'][k]=d[pos:pos+n];pos=(pos+n+3)&~3
  elif tok==4:continue
  elif tok==9:
   if stack:raise ValueError('unbalanced FDT')
   return outnodes
  else:raise ValueError('unknown FDT token')
 raise ValueError('missing FDT end')
def overlay_review(baseblob,overlayblob):
 b,o=nodes(baseblob),nodes(overlayblob);symbols=b.get('/__symbols__',{});fixups=o.get('/__fixups__',{})
 missing=sorted(set(fixups)-set(symbols))
 dangling=sorted(k for k in fixups if k in symbols and symbols[k].rstrip(b'\0').decode(errors='replace') not in b)
 explicit=[]
 for name,p in o.items():
  if name.startswith('/fragment@') and name.count('/')==1 and 'target-path' in p:
   dest=p['target-path'].rstrip(b'\0').decode(errors='replace');explicit.append({'fragment':name,'target_path':dest,'present_in_base':dest in b})
 return {'base_nodes':len(b),'overlay_nodes':len(o),'external_fixups':len(fixups),'missing_symbol_labels':missing,'dangling_symbol_targets':dangling,
  'explicit_target_paths':explicit,'qualification':'Static root/fixup evidence; not a hardware compatibility test.'}
overlay_checks={'stock':overlay_review(sb,so),'native':overlay_review(nb,no)}
# Replay only the historical stock pair and native pair in a private local directory.
# Never apply stock overlays to the already merged native tree.
fd=build/'scripts/dtc/fdtoverlay';fd=str(fd) if fd.is_file() and os.access(fd,os.X_OK) else shutil.which('fdtoverlay')
replays=[]
if fd:
 with tempfile.TemporaryDirectory(prefix='fb141-overlay-') as td:
  t=pathlib.Path(td)
  for label,b,o,expected in (('stock',sb,so,sm),('native',nb,no,nm)):
   p=t/(label+'-base.dtb');q=t/(label+'-overlay.dtbo');r=t/(label+'-merged.dtb');p.write_bytes(b);q.write_bytes(o)
   result=subprocess.run([fd,'-i',str(p),'-o',str(r),str(q)],capture_output=True,text=True,timeout=60)
   replay_sha=digest(r) if result.returncode==0 and r.is_file() else None
   replays.append({'pair':label,'returncode':result.returncode,'sha256':replay_sha,'historical_sha256':sha(expected),
    'exact_reproduction':replay_sha==sha(expected),'stderr':result.stderr[-1000:]})
save('overlay-applicability.json',{'historical_stock_dtb_index':base_index,'historical_stock_dtbo_index':stock_index,'historical_stock_overlay_sha256':sha(so),
 'native_overlay_sha256':sha(no),'native_already_merged_sha256':sha(nm),'static_pairs':overlay_checks,'fdtoverlay_available':bool(fd),'offline_replays':replays,
 'qualification':'Offline replay of two existing historical pairs only; no new DTB selection or stock overlay application to native merged DTB.'})
# Physical evidence: use the owner's already connected device, read-only.
# Do not reboot, request root, remount, flash, or collect device serials in reports.
def choose_tool(var,windows_name,linux_name):
 override=os.environ.get(var)
 if override:return override if pathlib.Path(override).is_file() or shutil.which(override) else None
 for p in (pathlib.Path('/mnt/c/ADB/platform-tools')/windows_name,pathlib.Path('/mnt/d/ADB/platform-tools')/windows_name):
  if p.is_file():return str(p)
 return shutil.which(linux_name)
adb=choose_tool('TAOYAO_ADB','adb.exe','adb');fastboot=choose_tool('TAOYAO_FASTBOOT','fastboot.exe','fastboot')
def run(argv,timeout=10):
 try:
  r=subprocess.run(argv,capture_output=True,timeout=timeout)
  return r.returncode,r.stdout,r.stderr
 except (subprocess.TimeoutExpired,OSError):return -1,b'',b''
def txt(b):return b.decode(errors='replace').strip()
def select(tool,kind):
 if not tool:return None,'TOOL_UNAVAILABLE',0
 rc,out,err=run([tool,'devices'],15)
 if rc:return None,'LIST_FAILED',0
 rows=[]
 for line in txt(out).splitlines():
  a=line.split()
  if len(a)>=2 and a[1] in ('device','unauthorized','offline','recovery','sideload','fastboot'):rows.append((a[0],a[1]))
 override=os.environ.get('TAOYAO_ADB_SERIAL' if kind=='adb' else 'TAOYAO_FASTBOOT_SERIAL')
 if override:
  rows=[r for r in rows if r[0]==override]
 if len(rows)!=1:return None,('NO_DEVICE' if not rows else 'MULTIPLE_DEVICES'),len(rows)
 serial,state=rows[0]
 if state not in (('device','recovery') if kind=='adb' else ('fastboot',)):return None,state.upper(),1
 return serial,'CONNECTED',1
selectors=('qcom,msm-id','qcom,board-id','qcom,pmic-id','qcom,pmic-id-size','qcom,platform-id','qcom,soc-id','qcom,sku-id')
ns=nodes(nm)['/'];ss=nodes(sm)['/']
def describe(p):
 result={}
 for n in ('model','compatible'):
  if n in p:result[n]=[v.decode(errors='replace') for v in p[n].split(b'\0') if v]
 result['selectors']={n:([f'0x{x:08x}' for x in struct.unpack('>'+str(len(p[n])//4)+'I',p[n])] if len(p[n])%4==0 else p[n].hex()) for n in selectors if n in p}
 return result
def index_list(s):
 if not s:return None
 vals=[]
 for x in s.strip().split(','):
  x=x.strip()
  if not re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',x):return None
  vals.append(int(x,16) if x.lower().startswith('0x') else int(x,10))
 return vals
serial,state,count=select(adb,'adb');device={'adb_available':bool(adb),'adb_state':state,'adb_matching_device_count':count,'device_writes':0}
props={};live={};selector_compare=[];identity=False;overlay_indices=None;live_base=None;caps={}
if serial:
 args=[adb,'-s',serial]
 for key in ('ro.product.device','ro.product.vendor.device','ro.product.system.device'):
  rc,devout,_=run(args+['shell','getprop',key]);props[key]=txt(devout) if rc==0 else ''
 identity=any(v.lower()=='taoyao' for v in props.values())
 if identity:
  for key in ('ro.boot.hardware','ro.boot.hardware.sku','ro.boot.product.hardware.sku','ro.boot.revision','ro.boot.dtb_idx','ro.boot.dtbo_idx','ro.boot.slot_suffix','ro.soc.model'):
   rc,devout,_=run(args+['shell','getprop',key]);props[key]=txt(devout) if rc==0 else ''
  for key in ('model','compatible')+selectors:
   for root in ('/proc/device-tree','/sys/firmware/devicetree/base'):
    rc,devout,_=run(args+['exec-out','cat',root+'/'+key])
    if rc==0 and 0<len(devout)<=4096:live[key]=devout;break
  for key in sorted({k for k in selectors if k in ns or k in ss or k in live}):
   a,b=live.get(key),ns.get(key)
   selector_compare.append({'property':key,'status':'UNAVAILABLE' if a is None else 'MATCH' if a==b else 'MISMATCH'})
  overlay_indices=index_list(props.get('ro.boot.dtbo_idx'));live_base=index_list(props.get('ro.boot.dtb_idx'))
 else:device['identity_gate']='NON_TAOYAO_OR_UNVERIFIED; no further device reads'
else:
 # If a device is already in fastboot, query a small allow-list of read-only
 # variables; never transition it to any other mode.
 fs,fstate,fcount=select(fastboot,'fastboot')
 device.update(fastboot_available=bool(fastboot),fastboot_state=fstate,fastboot_matching_device_count=fcount)
 if fs:
  args=[fastboot,'-s',fs]
  def getvar(key):
   rc,out,err=run(args+['getvar',key])
   if rc:return None
   for line in txt(out+b'\n'+err).splitlines():
    m=re.match(r'^(?:\(bootloader\)\s*)?'+re.escape(key)+r':\s*(.*?)\s*$',line)
    if m:return m[1]
   return None
  props['fastboot.product']=getvar('product')
  identity=(props['fastboot.product'] or '').lower()=='taoyao'
  if identity:
   for key in ('current-slot','hw-revision','variant'):
    props['fastboot.'+key]=getvar(key)
   for key in ('boot_a','boot_b','vendor_boot_a','vendor_boot_b'):
    v=getvar('partition-size:'+key)
    if v and re.fullmatch(r'0[xX][0-9a-fA-F]+|[0-9]+',v):caps[key]=int(v,16) if v.lower().startswith('0x') else int(v)
  else:device['identity_gate']='NON_TAOYAO_OR_UNVERIFIED; no further device reads'
root_exact=bool(selector_compare and all(x['status']=='MATCH' for x in selector_compare))
reported_overlay_match=(overlay_indices==[stock_index]) if overlay_indices is not None else None
reported_base_match=(live_base==[base_index]) if live_base is not None else None
device.update(product_identity_match=identity,properties=props,live_root=describe(live),selector_comparison=selector_compare,
 live_root_selector_exact_match=root_exact,reported_dtb_indices=live_base,reported_dtbo_indices=overlay_indices,
 reported_base_index_matches_historical=reported_base_match,reported_overlay_indices_match_historical=reported_overlay_match,
 read_only_fastboot_partition_sizes=caps,qualification='Live property evidence only; absent values remain unverified. No device serial, root access, reboot, flash or remount.')
save('physical-board-evidence.json',device)
summary={'kernel_release':release,'historical_stock_dtb_index':base_index,'historical_stock_dtbo_index':stock_index,
 'historical_overlay_unique_hash_match':True,'native_overlay_already_merged':True,'offline_replay_exact_count':sum(x['exact_reproduction'] for x in replays),
 'offline_replays_attempted':len(replays),'device_product_identity_match':identity,'live_root_selector_exact_match':root_exact,
 'reported_base_index_matches_historical':reported_base_match,'reported_overlay_indices_match_historical':reported_overlay_match,
 'adb_state':state,'live_board_evidence_consistent':bool(identity and root_exact and reported_overlay_match and reported_base_match),'physical_board_identity_fully_verified':False,'actual_partition_capacity_verified':bool(len(caps)==4),
 'production_dtb_selected':False,'runtime_selinux_verified':False,'flash_ready':False,
 'stock_images_modified':False,'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('HISTORICAL BOARD/OVERLAY MATCH AND READ-ONLY DEVICE EVIDENCE; PRODUCTION DTB UNVERIFIED; NOT FLASHABLE\n')
print(f"FB141: DTB={base_index}; DTBO={stock_index}; replay={summary['offline_replay_exact_count']}/{len(replays)}; adb={state}; live selectors={root_exact}; reported DTBO match={reported_overlay_match}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
