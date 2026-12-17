#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch127-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,subprocess,shutil,os
base,k,out=map(pathlib.Path,sys.argv[1:]); started=time.monotonic()
stems={101:'yqXHhGg6',103:'etBhAfXY',119:'lQBrIf1u',120:'c1boaVZp',121:'f6dBa1RD',123:'Fz2adu6n',126:'0Jnwtlny'}
def get(b,n):
 s=f'K17555-fast-batch{b}-reports-{stems[b]}';p=base/s/n
 if p.is_file():
  if p.stat().st_size>24*1024*1024:raise ValueError('oversized report')
  return p.read_bytes()
 with tarfile.open(base/(s+'.tar.gz'),'r:gz') as t:
  m=t.getmember(s+'/'+n)
  if not m.isfile() or m.size>24*1024*1024:raise ValueError('invalid report member')
  return t.extractfile(m).read()
def j(b,n='summary.json'):return json.loads(get(b,n))
def save(n,x):(out/n).write_text(json.dumps(x,indent=2)+'\n')
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for x in iter(lambda:f.read(1024*1024),b''):h.update(x)
 return h.hexdigest()
prev,last,full=(j(b) for b in (126,121,103));release=last['kernel_release']
if prev['kernel_release']!=release or full['kernel_release']!=release or not last['depmod_pass']:raise ValueError('previous stage invalid')
candidate=pathlib.Path(last['candidate_path'])
if not candidate.is_file() or digest(candidate)!=last['candidate_sha256']:raise ValueError('FB121 candidate changed')
providers=j(119,'provider-resolution.json')['providers'];compiled=j(120,'compiled-providers.json');abi={x['module']:x for x in j(101,'native-module-abi.json')}
tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
first={x['module'] for x in j(121,'module-order.json')};rows=[];nm=shutil.which('llvm-nm') or shutil.which('nm');cache={}
for p in compiled:
 # Only native DT providers are candidates for the candidate ramdisk.
 if not any(x['side']=='native' for x in p['observed_in']):continue
 comp=p['compatible']; evidence=[]
 for src in providers.get(comp,{}).get('source_matches',[]):
  rel=pathlib.PurePosixPath(src['path'])
  if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe source path')
  f=k/rel
  if not f.is_file() or f.is_symlink():continue
  lines=f.read_text(errors='replace').splitlines();i=src['line']-1
  if not 0<=i<len(lines) or '"'+comp+'"' not in lines[i]:raise ValueError('provider source changed '+str(rel))
  # Restrict association to the same initializer braces, not neighbouring entries.
  text='\n'.join(lines[max(0,i-2):min(len(lines),i+4)])
  entries=re.findall(r'\{[^{}]*\.compatible\s*=\s*"'+re.escape(comp)+r'"[^{}]*\}',text,re.S)
  descriptors=[]
  for entry in entries:descriptors.extend(re.findall(r'\.data\s*=\s*&\s*([A-Za-z_]\w*)',entry))
  evidence.append({'source':str(rel),'source_sha256':digest(f),'line':i+1,'descriptor_symbols':sorted(set(descriptors))})
 modules=[]
 for m in p['compiled_module_aliases']:
  n=m['module'];r=abi.get(n)
  if not r:modules.append({'module':n,'status':'NO_ABI_RECORD'});continue
  rel=pathlib.PurePosixPath(r['path'])
  if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe module path')
  f=tree/rel
  if not f.is_file() or digest(f)!=r['sha256'] or r['problems'] or r['crc_mismatches']:raise ValueError('provider module ABI/hash mismatch '+n)
  if n not in cache:
   if nm:
    q=subprocess.run([nm,'-a',str(f)],capture_output=True,text=True)
    cache[n]=({'status':'OK','symbols':{x.split()[-1] for x in q.stdout.splitlines() if x.split()}} if q.returncode==0 else {'status':'FAILED','symbols':set()})
   else:cache[n]={'status':'UNAVAILABLE','symbols':set()}
  desc=sorted({d for e in evidence for d in e['descriptor_symbols']})
  modules.append({'module':n,'abi_hash_match':True,'in_FB121_first_stage':n in first,'nm_status':cache[n]['status'],
                  'descriptor_symbols':[{'name':d,'found':d in cache[n]['symbols'] if cache[n]['status']=='OK' else None} for d in desc]})
 rows.append({'compatible':comp,'source_matches':evidence,'compiled_modules':modules,'runtime_bound':False})
save('provider-registration-review.json',{'providers':rows,'qualification':'Static match-table and symbols only. Descriptor membership, source-to-build identity and probe at runtime are not proven.'})
explicit=os.environ.get('TAOYAO_INIT_SOURCE'); roots=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO/ROM_WORKSPACE/system/core/init'),pathlib.Path('/root/TAOYAO/system/core/init'),pathlib.Path('/root/android/system/core/init')]
found=[]
for root in roots:
 if root.is_dir() and not root.is_symlink():
  files=[]
  for name in ('init.cpp','first_stage_init.cpp','first_stage_mount.cpp'):
   f=root/name
   if f.is_file() and not f.is_symlink():files.append({'file':name,'sha256':digest(f)})
  if files:found.append({'directory':str(root),'files':files})
save('init-source-discovery.json',{'checked_paths':[str(x) for x in roots],'candidates':found,'source_matches_stock_init_verified':False,'network_download_attempted':False})
identified=sum(any(e['descriptor_symbols'] for e in x['source_matches']) for x in rows)
summary={'kernel_release':release,'candidate_sha256_match':True,'native_provider_count':len(rows),'source_descriptors_found':identified,
 'init_source_candidates':len(found),'source_matches_build_verified':False,'provider_runtime_registration_verified':False,
 'first_stage_path_verified':False,'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,
 'source_changes':0,'build_performed':False,'device_writes':0,'elapsed_seconds':round(time.monotonic()-started,1)}
save('summary.json',summary);(out/'status').write_text('STATIC REGISTRATION EVIDENCE; RUNTIME AND INIT UNVERIFIED; NOT FLASHABLE\n')
print(f'FB127: native providers={len(rows)}; source descriptors={identified}; init candidates={len(found)}; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
