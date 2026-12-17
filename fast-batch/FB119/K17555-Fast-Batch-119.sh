#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
KERNEL=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch119-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$KERNEL" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import sys,pathlib,tarfile,json,re,time,hashlib,os
base,k,out=map(pathlib.Path,sys.argv[1:]); start=time.monotonic();stem='K17555-fast-batch118-reports-km05NAWK'
def read(n):
 p=base/stem/n
 if p.is_file():return p.read_bytes()
 with tarfile.open(base/(stem+'.tar.gz'),'r:gz') as t:
  m=t.getmember(stem+'/'+n)
  if not m.isfile() or m.size>24*1024*1024:raise ValueError('invalid report member')
  return t.extractfile(m).read()
def save(n,x):(out/n).write_text(json.dumps(x,indent=2)+'\n')
s=json.loads(read('summary.json')); resources=json.loads(read('display-resource-bindings.json'))
if not s['candidate_sha256_match'] or not s['dtb_hashes_match']:raise ValueError('FB118 baseline incomplete')
if not k.is_dir():raise FileNotFoundError('kernel source directory missing')
# Only exact compatible strings: their appearance in source is evidence of a match table,
# not proof the driver was compiled, bound, or configured for the running device.
providers={}
for side,dt in resources['dt'].items():
 for category in ('clocks','interconnects'):
  for path,comps in dt[category].get('provider_compatibles',{}).items():
   for comp in comps:
    if comp=='syscon':continue
    providers.setdefault(comp,{'observed_in':[],'source_matches':[]})['observed_in'].append({'side':side,'category':category,'path':path})
roots=['drivers/clk/qcom','drivers/interconnect/qcom']; files=0
for root in roots:
 p=k/root
 if not p.is_dir():continue
 for dirpath,dirs,names in os.walk(p,followlinks=False):
  dirs[:]=sorted(x for x in dirs if not (pathlib.Path(dirpath)/x).is_symlink())
  for name in sorted(names):
   f=pathlib.Path(dirpath)/name
   if f.is_symlink() or f.suffix not in ('.c','.h') or f.stat().st_size>1048576:continue
   files+=1
   for num,line in enumerate(f.read_text(errors='replace').splitlines(),1):
    for comp,obj in providers.items():
     if '"'+comp+'"' in line:
      obj['source_matches'].append({'path':str(f.relative_to(k)),'line':num,'text':line.strip()[:400]})
# Search direct dt-binding headers included by matching drivers, preserving the
# file context instead of interpreting numeric IDs across unrelated providers.
for comp,obj in providers.items():
 headers={}
 for match in obj['source_matches']:
  f=k/match['path']
  for line in f.read_text(errors='replace').splitlines():
   m=re.match(r'^\s*#\s*include\s*[<"](dt-bindings/(?:clock|interconnect)/[^>"]+)[>"]',line)
   if not m:continue
   rel=m.group(1); path=k/'include'/rel
   if not path.is_file() or path.is_symlink() or path.stat().st_size>1048576:continue
   headers[rel]={'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'definitions':[]}
   for num,text in enumerate(path.read_text(errors='replace').splitlines(),1):
    if re.match(r'^\s*#\s*define\s+\w+\s+',text):headers[rel]['definitions'].append({'line':num,'text':text.strip()[:300]})
 obj['direct_included_binding_headers']=headers
save('provider-resolution.json',{'providers':providers,'source_matches_build_verified':False,'runtime_binding_verified':False,
 'note':'Direct includes only; absent includes do not prove a binding is missing. Stock source identity is unverified.'})
resolved=sum(bool(x['source_matches']) for x in providers.values());summary={'kernel_release':s['kernel_release'],'provider_compatible_count':len(providers),
 'compatible_strings_with_source_matches':resolved,'files_scanned':files,'source_matches_build_verified':False,
 'clock_id_semantics_verified':False,'interconnect_route_verified':False,'first_stage_path_verified':False,
 'display_hardware_verified':False,'fbe_runtime_verified':False,'flash_ready':False,'source_changes':0,'build_performed':False,'device_writes':0,
 'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary);(out/'status').write_text('STATIC PROVIDER SOURCE REVIEW; RUNTIME UNVERIFIED; NOT FLASHABLE\n')
print(f'FB119: provider compatibles={len(providers)}; matched in source={resolved}; runtime=UNVERIFIED')
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
