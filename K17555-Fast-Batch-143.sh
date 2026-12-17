#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB143-NOT-FLASHABLE}
BUILD=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch143-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$BUILD" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,gzip,io,stat,time,collections,subprocess,tempfile,shutil,re,os,struct,heapq,ctypes,ctypes.util,errno
base,stage,build,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic()
stems={100:'BjBg7GUq',101:'yqXHhGg6',107:'ctJN6PH6',111:'JMVvekVA',112:'o9n2F8Bd',132:'j2T0fdpR',133:'4AiAZSE1','135.1':'5vme7Hyk',136:'rjW0OCGk',137:'cclbfGWs',138:'2OceJxcq',97:'q6mgyv5u',98:'iHn209ZR',116:'ZVFojWwr',139:'vSt0XYit',90:'xolXS2GN',140:'S09r3YXn',141:'OmpvajEo',142:'3ujQXxoY'}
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
def require(ok,msg):
 if not ok:raise ValueError(msg)
def readrange(p,o,n):
 require(0<=o and 0<=n<=256*1024*1024 and o+n<=p.stat().st_size,'segment outside image')
 with p.open('rb') as f:f.seek(o);d=f.read(n)
 require(len(d)==n,'truncated segment')
 return d
def u32(d,o):return struct.unpack_from('<I',d,o)[0]
def pad(n,p):return (n+p-1)//p*p
def footer(p):
 d=readrange(p,p.stat().st_size-64,64)
 if d[:4]!=b'AVBf':return {'present':False}
 _,a,b,orig,off,size,_=struct.unpack('>4sIIQQQ28s',d)
 require(orig<=off and off+size<=p.stat().st_size-64 and size>=256,'invalid AVB footer')
 require(readrange(p,off,4)==b'AVB0','invalid VBMeta header')
 return {'present':True,'version':[a,b],'original_image_bytes':orig,'vbmeta_offset':off,'vbmeta_bytes':size,'range_valid':True}
a,b,c,d,e=(j(i) for i in (101,139,140,141,142))
require(len({x['kernel_release'] for x in (a,b,c,d,e)})==1,'release mismatch')
require(e['boot_images_created'] and e['roundtrip_pass'] and not e['flash_ready'],'FB142 not validated')
require(d['offline_replay_exact_count']==d['offline_replays_attempted']==2 and d['historical_stock_dtb_index']==7 and d['historical_stock_dtbo_index']==22,'historical replay mismatch')
layout=j(139,'boot-packaging-preflight.json')
refs=j(139,'packaging-inputs.json')
stockpaths={n:pathlib.Path(layout[n]['stock_path']) for n in ('boot','vendor_boot')}
for p in stockpaths.values():require(digest(p)==e['stock_images_sha256'][str(p)],'stock image changed: '+str(p))
images={pathlib.Path(x['path']).name:x for x in e['images']}
require(set(images)=={'boot.NOT-FLASHABLE.img','vendor_boot.NOT-FLASHABLE.img'},'FB142 image inventory invalid')
checks=[];avb=[]
for name,labels,expected_hashes in (
 ('boot',['kernel','generic_ramdisk'],[a['image_sha256'],refs['generic_ramdisk']['sha256']]),
 ('vendor_boot',['vendor_ramdisk','experimental_merged_dtb'],[refs['vendor_ramdisk']['sha256'],refs['experimental_dtb']['sha256']])):
 r=images[name+'.NOT-FLASHABLE.img'];p=pathlib.Path(r['path']);s=stockpaths[name]
 require(p.stat().st_size==r['bytes'] and digest(p)==r['sha256'],'FB142 image identity changed')
 if name=='boot':
  hs=1580;page=4096;h=readrange(p,0,hs);original=readrange(s,0,hs)
  require(h[:8]==b'ANDROID!' and u32(h,40)==3 and u32(h,20)==hs,'invalid boot v3')
  sizes=[u32(h,8),u32(h,12)];allowed=set(range(8,16))
 else:
  hs=2112;h=readrange(p,0,hs);original=readrange(s,0,hs);page=u32(h,12)
  require(h[:8]==b'VNDRBOOT' and u32(h,8)==3 and u32(h,2096)==hs and page==layout[name]['page_size'] and page>=2048 and not page&(page-1),'invalid vendor_boot v3')
  sizes=[u32(h,24),u32(h,2100)];allowed=set(range(24,28))|set(range(2100,2104))
 delta={i for i,(l,rh) in enumerate(zip(h,original)) if l!=rh}
 require(delta<=allowed,'stock header fields changed unexpectedly')
 require(not any(readrange(p,hs,pad(hs,page)-hs)),'nonzero header padding')
 pos=pad(hs,page);actual=[]
 for label,n,wanted in zip(labels,sizes,expected_hashes):
  data=readrange(p,pos,n);require(sha(data)==wanted,'component hash mismatch: '+label)
  if label=='kernel':require(data[56:60]==b'ARM\x64','invalid ARM64 Image')
  elif label.endswith('ramdisk'):require(data[:2]==b'\x1f\x8b','invalid gzip signature')
  else:nodes(data)
  require(not any(readrange(p,pos+n,pad(n,page)-n)),'nonzero segment padding')
  actual.append({'component':label,'offset':pos,'bytes':n,'sha256':sha(data)})
  pos+=pad(n,page)
 require(actual==r['components'] and pos==p.stat().st_size,'component geometry changed')
 sf=footer(s);nf=footer(p)
 require(sf['present']==layout[name]['avb_footer']['present'] and (not sf['present'] or sf==layout[name]['avb_footer']),'stock AVB footer differs from FB139')
 require(not nf['present'],'unexpected candidate footer')
 checks.append({'image':name,'sha256':r['sha256'],'bytes':pos,'header_version':3,'page_size':page,'components':actual,'stock_header_metadata_preserved':True,'fits_stock_file_length':pos<=s.stat().st_size,'roundtrip_pass':True})
 avb.append({'image':name,'stock_footer':sf,'candidate_footer':nf,'candidate_payload_authenticated':False,'stock_file_length':s.stat().st_size,'candidate_payload_bytes':pos})
for r in layout['vbmeta_files']:
 p=pathlib.Path(r['path']);require(p.stat().st_size==r['bytes'] and digest(p)==r['sha256'] and readrange(p,0,4)==b'AVB0','stock vbmeta changed')
save('image-validation.json',checks)
save('avb-review.json',{'images':avb,'stock_vbmeta_files':layout['vbmeta_files'],'stock_metadata_unchanged':True,'stock_signature_trust_verified':False,'candidate_authentication_verified':False,'verification_policy_changed':False,'qualification':'Metadata integrity and footer checks only. Unsigned candidates are not authenticated, and stock signatures cannot authenticate changed payloads.'})
# Reuse FB140 stock DTBO inventory and FB141 historical pairing.
dtbo=stockpaths['vendor_boot'].parent/'dtbo.img';inventory=j(140,'stock-dtbo-review.json');board=j(140,'dtb-board-selection-review.json')
require(digest(dtbo)==inventory['sha256'],'stock DTBO hash changed')
magic,total,hs,es,count,off,page,version=struct.unpack('>8I',readrange(dtbo,0,32))
require(magic==0xd7b7ab1e and 32<=hs<=total<=dtbo.stat().st_size and 32<=es<=4096 and 24<=count<=4096 and off>=hs and off+es*count<=total,'invalid DTBO table')
def entry(i):
 row=readrange(dtbo,off+i*es,es)
 size,at,idv,rev,*custom=struct.unpack_from('>8I',row)
 require(0<size<=24*1024*1024 and at>=off+es*count and at+size<=total,'invalid overlay extent')
 data=readrange(dtbo,at,size);ref=inventory['entries'][i]
 require(ref['index']==i and ref['sha256']==sha(data) and ref['bytes']==size and ref['id']==hex(idv) and ref['rev']==hex(rev) and ref['custom']==list(map(hex,custom)),'overlay inventory mismatch')
 return data,ref
o22,r22=entry(22);o23,r23=entry(23)
sb=get(90,'stock-base.dtb');historical=get(90,'stock-merged.dtb')
require(sha(sb)==board['historical_stock_reference_sha256'] and sha(o22)==sha(get(90,'stock-overlay.dtbo')),'historical stock pairing changed')
def diff(left,right):
 l,r=nodes(left),nodes(right)
 added=sorted(set(r)-set(l));removed=sorted(set(l)-set(r));changed=[]
 for path in sorted(set(l)&set(r)):
  names=sorted(k for k in set(l[path])|set(r[path]) if l[path].get(k)!=r[path].get(k))
  if names:changed.append({'node':path,'properties':names})
 return {'added_nodes':added,'removed_nodes':removed,'changed_nodes':changed,'counts':{'added':len(added),'removed':len(removed),'changed':len(changed)}}
def roots(data):
 root=nodes(data)['/']; result={}
 for k,v in root.items():
  if k in ('model','compatible'):
   result[k]=[x.decode(errors='replace') for x in v.rstrip(b'\0').split(b'\0')]
  elif k.startswith('qcom,') and ('id' in k or 'sku' in k):
   result[k]=v.hex()
 return result
raw=diff(o22,o23)
fd=build/'scripts/dtc/fdtoverlay';fd=str(fd) if fd.is_file() and os.access(fd,os.X_OK) else shutil.which('fdtoverlay')
merged={};rows=[]
if fd:
 with tempfile.TemporaryDirectory(prefix='fb143-stock-dtb-') as td:
  t=pathlib.Path(td);bpath=t/'base.dtb';bpath.write_bytes(sb)
  for i,data in ((22,o22),(23,o23)):
   o=t/f'{i}.dtbo';p=t/f'{i}.dtb';o.write_bytes(data)
   try:
    run=subprocess.run([fd,'-i',str(bpath),'-o',str(p),str(o)],capture_output=True,timeout=60)
    if run.returncode==0 and p.is_file():
     merged[i]=p.read_bytes();nodes(merged[i])
    rows.append({'index':i,'returncode':run.returncode,'sha256':sha(merged[i]) if i in merged else None,'stderr':run.stderr.decode(errors='replace')[-1000:]})
   except (OSError,subprocess.TimeoutExpired) as ex:rows.append({'index':i,'error':str(ex)})
exact22=22 in merged and sha(merged[22])==sha(historical)
comparison=diff(merged[22],merged[23]) if 22 in merged and 23 in merged else None
same=bool(comparison is not None and not any(comparison['counts'].values()))
save('stock-dtbo-22-23.json',{'base_index':7,'entries':[r22,r23],'raw_overlay_diff':raw,'root_properties':{'22':roots(o22),'23':roots(o23)},'replays':rows,'stock22_exact_historical':exact22,'merged_root_properties':{str(i):roots(m) for i,m in merged.items()},'merged_diff':comparison,'merged_property_maps_equal':same,'physical_board_selection_verified':False,'qualification':'Replay performed only on stock base. No overlay applied to native merged DTB; matching property maps do not prove physical board selection.'})
# FB141 used the currently installed port. Its unreadable live DT properties
# are not physical board evidence. Prior capacity measurements are reused only
# if present, actual and complete for boot/vendor_boot A/B.
physical=j(141,'physical-board-evidence.json')
caps=physical.get('read_only_fastboot_partition_sizes',{})
needed={'boot_a':checks[0]['bytes'],'boot_b':checks[0]['bytes'],'vendor_boot_a':checks[1]['bytes'],'vendor_boot_b':checks[1]['bytes']}
cap_verified=bool(physical.get('product_identity_match') and all(isinstance(caps.get(k),int) and caps[k]>=n for k,n in needed.items()))
save('bootloader-compatibility.json',{'historical_dtb_index':7,'historical_dtbo_index':22,'installed_port_reported_dtbo_indices':physical.get('reported_dtbo_indices'),'physical_board_selection_verified':False,'installed_port_dtb_read_usable':False,'prior_partition_sizes':caps,'candidate_payload_sizes_fit_prior_measured_partitions':cap_verified,'stock_header_format_match':True,'candidate_authentication_verified':False,'bootloader_acceptance_verified':False,'runtime_verified':False,'device_operations':0})
blockers=['Candidate AVB authentication/bootloader acceptance not established','Physical board selection not verified','First-stage/recovery runtime and SELinux permissions not verified']
if not cap_verified:blockers.append('Actual boot/vendor_boot capacity not verified')
if not exact22 or comparison is None:blockers.append('Stock overlay comparison incomplete')
summary={'kernel_release':e['kernel_release'],'image_validation_pass':True,'stock22_exact_historical':exact22,'stock23_replay_pass':23 in merged,'stock_overlay_comparison_complete':exact22 and comparison is not None,'merged_property_maps_equal':same,'overlay_diff_counts':comparison['counts'] if comparison else None,'partition_capacity_verified':cap_verified,'stock_avb_metadata_unchanged':True,'candidate_avb_authenticated':False,'bootloader_acceptance_verified':False,'runtime_verified':False,'flash_ready':False,'device_writes':0,'build_performed':False,'blockers':blockers,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('IMAGE STRUCTURE PASS; STOCK DTBO COMPARISON '+('COMPLETE' if summary['stock_overlay_comparison_complete'] else 'INCOMPLETE')+'; NOT FLASHABLE\n')
print(f"FB143: images=2/2; DTBO22 replay={exact22}; DTBO23 replay={23 in merged}; DT diff={summary['overlay_diff_counts']}; AVB=UNAUTHENTICATED; capacity={cap_verified}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
