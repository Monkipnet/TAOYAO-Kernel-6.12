#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch128-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,hashlib,time,re,subprocess,shutil,os
base,k,out=map(pathlib.Path,sys.argv[1:]);started=time.monotonic()
stems={101:'yqXHhGg6',103:'etBhAfXY',121:'f6dBa1RD',127:'DofWJvZV'}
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
prev,last,full=(j(b) for b in (127,121,103));release=last['kernel_release']
if prev['kernel_release']!=release or full['kernel_release']!=release or not last['depmod_pass']:raise ValueError('previous stage invalid')
candidate=pathlib.Path(last['candidate_path'])
if not candidate.is_file() or digest(candidate)!=last['candidate_sha256']:raise ValueError('FB121 candidate changed')
abi={x['module']:x for x in j(101,'native-module-abi.json')};tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
providers=j(127,'provider-registration-review.json')['providers'];first={x['module'] for x in j(121,'module-order.json')};nm=shutil.which('llvm-nm') or shutil.which('nm');rows=[]
for comp in ('qcom,gcc-sc7280','qcom,sc7280-dispcc'):
 matches=[x for x in providers if x['compatible']==comp]
 if len(matches)!=1:raise ValueError('ambiguous provider '+comp)
 r=matches[0];sources=[]
 for x in r['source_matches']:
  rel=pathlib.PurePosixPath(x['source'])
  if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe source path')
  p=k/rel
  if not p.is_file() or p.is_symlink() or digest(p)!=x['source_sha256']:raise ValueError('source changed '+str(rel))
  text=p.read_text(errors='replace'); lines=text.splitlines()
  # Collect exact probe declarations and registration assignments with bounded context.
  hits=[];functions=set()
  for i,line in enumerate(lines):
   if re.search(r'\bprobe\s*=|\b[A-Za-z_]\w*probe\s*\(',line):
    m=re.search(r'\.probe\s*=\s*([A-Za-z_]\w*)',line)
    if m:functions.add(m.group(1))
    m=re.search(r'\b([A-Za-z_]\w*probe)\s*\(',line)
    if m:functions.add(m.group(1))
    hits.append({'line':i+1,'text':line.strip()[:400]})
  # Direct references to clock registration helpers and descriptors are evidence,
  # not proof of control flow or successful probe.
  details=[]
  for i,line in enumerate(lines):
   if re.search(r'\b(?:qcom_cc_really_probe|qcom_cc_probe|qcom_cc_map|qcom_cc_register_rcg_dfs|devm_of_clk_add_hw_provider|devm_clk_hw_register|clk_hw_register|qcom_cc_desc)\b',line):details.append({'line':i+1,'text':line.strip()[:400]})
  sources.append({'path':str(rel),'sha256':x['source_sha256'],'probe_names':sorted(functions),'probe_lines':hits[:100],'registration_lines':details[:200],
                  'source_lines_truncated':len(hits)>100 or len(details)>200})
 modules=[]
 for m in r['compiled_modules']:
  n=m['module'];a=abi.get(n)
  if not a:continue
  rel=pathlib.PurePosixPath(a['path'])
  if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe module path')
  p=tree/rel
  if not p.is_file() or digest(p)!=a['sha256'] or a['problems'] or a['crc_mismatches']:raise ValueError('module ABI/hash mismatch '+n)
  symbols=set();state='UNAVAILABLE'
  if nm:
   q=subprocess.run([nm,'-a',str(p)],capture_output=True,text=True);state='OK' if q.returncode==0 else 'FAILED'
   if q.returncode==0:symbols={x.split()[-1] for x in q.stdout.splitlines() if x.split()}
  functions=sorted({n for s in sources for n in s['probe_names']})
  modules.append({'module':n,'abi_hash_match':True,'in_FB121_first_stage':n in first,'nm_status':state,
                  'probe_symbols':[{'name':f,'found':f in symbols if state=='OK' else None} for f in functions]})
 rows.append({'compatible':comp,'sources':sources,'compiled_modules':modules,'runtime_probe_verified':False})
save('clock-probe-review.json',{'providers':rows,'qualification':'Source lines and symbols are static evidence; indirect helper paths, source-to-build identity and successful runtime probe are unverified.'})
explicit=os.environ.get('TAOYAO_INIT_SOURCE');roots=[pathlib.Path(explicit)] if explicit else [pathlib.Path('/root/TAOYAO/ROM_WORKSPACE/system/core/init'),pathlib.Path('/root/TAOYAO/system/core/init'),pathlib.Path('/root/android/system/core/init')]
found=[]
for root in roots:
 if root.is_dir() and not root.is_symlink():
  files=[]
  for name in ('init.cpp','first_stage_init.cpp','first_stage_mount.cpp'):
   p=root/name
   if p.is_file() and not p.is_symlink():files.append({'file':name,'sha256':digest(p)})
  if files:found.append({'directory':str(root),'files':files})
save('init-source-discovery.json',{'checked_paths':[str(x) for x in roots],'candidates':found,'identity_verified':False,'network_download_attempted':False})
summary={'kernel_release':release,'candidate_sha256_match':True,'clock_providers':len(rows),'providers_with_probe_source':sum(any(s['probe_names'] for s in r['sources']) for r in rows),
 'providers_with_probe_symbol':sum(any(any(v['found'] is True for v in m['probe_symbols']) for m in r['compiled_modules']) for r in rows),
 'init_source_candidates':len(found),'source_matches_build_verified':False,'provider_runtime_probe_verified':False,'first_stage_path_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-started,1)}
save('summary.json',summary);(out/'status').write_text('STATIC CLOCK PROBE REVIEW; INIT AND RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f"FB128: clock providers={len(rows)}; probe source={summary['providers_with_probe_source']}; init candidates={len(found)}; runtime=UNVERIFIED")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
