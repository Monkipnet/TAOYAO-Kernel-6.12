#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
K=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB108-MIGRATION-NOT-FLASHABLE}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch108-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$B" "$K" "$STAGE" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,os,tarfile,json,hashlib,struct,fnmatch,re,subprocess,shutil,time,tempfile,gzip,io,stat
base,b,k,stage,out=map(pathlib.Path,sys.argv[1:])
def save(name,v):(out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(batch,name):
    p=base/batch/name
    if p.is_file():return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>24*1024*1024:raise ValueError(name)
        return t.extractfile(m).read()
def j(batch,name):return json.loads(prior(batch,name))
def sha(d):return hashlib.sha256(d).hexdigest()
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
def check(args):
    r=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    if r.returncode:raise RuntimeError(f'{args[0]} rc={r.returncode}: {r.stderr.strip()}')
    return r.stdout.strip()
start=time.monotonic()
fb107='K17555-fast-batch107-reports-ctJN6PH6'
fb106='K17555-fast-batch106-reports-xGYzX02z'
fb105='K17555-fast-batch105-reports-37KTxRKl'
fb103='K17555-fast-batch103-reports-etBhAfXY'
fb101='K17555-fast-batch101-reports-yqXHhGg6'
fb100='K17555-fast-batch100-reports-BjBg7GUq'
last=j(fb107,'summary.json');full=j(fb103,'summary.json');build=j(fb101,'summary.json')
if not last['stock_ramdisk_recovered'] or not last['dtb_match'] or last['fragments_parsed']!=last['fragment_count'] or not full['depmod_pass']:
    raise ValueError('FB107/FB103 baseline incomplete')
if digest(b/'arch/arm64/boot/Image')!=build['image_sha256'] or digest(b/'Module.symvers')!=build['module_symvers_sha256'] or (b/'.config').read_bytes()!=prior(fb100,'config.after'):
    raise ValueError('Kernel build changed since FB107')
release=full['kernel_release'];tree=pathlib.Path(full['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
if not tree.is_dir():raise FileNotFoundError(tree)
inventory={}
for rec in j(fb101,'native-module-abi.json'):inventory[rec['module']]={'path':rec['path'],'sha256':rec['sha256']}
for rec in j(fb103,'external-abi.json'):
    if not rec['problems']:inventory[rec['name']]={'path':'extra/'+pathlib.Path(rec['path']).name,'sha256':rec['sha256']}
if len(inventory)!=307:raise ValueError('Native inventory mismatch')
builtin={norm(l) for l in (tree/'modules.builtin').read_text().splitlines() if l.strip()}
graph={}
for line in (tree/'modules.dep').read_text().splitlines():
    l,sep,r=line.partition(':')
    if sep:graph[norm(l)]=[norm(x) for x in r.split()]
if set(graph)!=set(inventory):raise ValueError('Native modules.dep mismatch')
baseline=j(fb106,'probe-order-review.json')['module_order']; baseline_set=set(baseline)
mapping=j(fb105,'dt-driver-mapping.json')
lists=j(fb107,'stock-module-load-review.json')
primary=[x for x in lists if x['path']=='lib/modules/5.4-gki/modules.load' and x['eligible_for_normal_boot_review']]
secondary=[x for x in lists if x not in primary]
if len(primary)!=1 or primary[0]['entries']!=45:raise ValueError('Expected FB107 primary 45-module list')
stock_order=primary[0]['modules']
# Recover only metadata from verified stock ELF files. Never copy old binaries to the candidate.
def parse_cpio(d):
    pos=0;trailers=0
    while pos<len(d):
        if d[pos:pos+6] not in (b'070701',b'070702'):
            if d[pos]==0:pos+=1;continue
            raise ValueError('Unexpected CPIO data')
        if pos+110>len(d):raise ValueError('Truncated CPIO')
        v=[int(d[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        mode,size,ns=v[1],v[6],v[11];pos+=110
        if not 1<=ns<=4096 or pos+ns>len(d):raise ValueError('Bad CPIO name')
        raw=d[pos:pos+ns]
        if not raw.endswith(b'\0'):raise ValueError('Bad CPIO name termination')
        pp=pathlib.PurePosixPath(raw[:-1].decode(errors='replace'));pos=(pos+ns+3)&~3
        if pp.is_absolute() or '..' in pp.parts:raise ValueError('Unsafe CPIO entry')
        if pos+size>len(d):raise ValueError('Truncated CPIO entry')
        data=d[pos:pos+size];pos=(pos+size+3)&~3
        if str(pp)=='TRAILER!!!':trailers+=1;continue
        yield str(pp),mode,data
    if not trailers:raise ValueError('No CPIO trailer')
frags=j(fb107,'stock-fragment-inventory.json');stock_meta={}
with tempfile.TemporaryDirectory(prefix='fb108-stock-inspection-') as tmp:
    temp=pathlib.Path(tmp)
    for frag in frags:
        p=pathlib.Path(frag['reference_path']);raw=p.read_bytes()
        if sha(raw)!=frag['sha256']:raise ValueError('Stock fragment changed')
        if frag['compression']!='gzip':raise ValueError('Expected recovered gzip ramdisk')
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f: data=f.read(512*1024*1024+1)
        if len(data)>512*1024*1024:raise ValueError('Ramdisk exceeds limit')
        expected={r['path']:r['sha256'] for r in frag['stock_modules']}
        for name,mode,contents in parse_cpio(data):
            if name not in expected or not stat.S_ISREG(mode):continue
            if sha(contents)!=expected[name]:raise ValueError('Stock module SHA mismatch')
            n=norm(name)
            if n in stock_meta:raise ValueError('Duplicate stock module name')
            p=temp/(n+'.ko');p.write_bytes(contents)
            stock_meta[n]={'path':name,'sha256':expected[name],'vermagic':check(['modinfo','-F','vermagic',p]),
                'aliases':check(['modinfo','-F','alias',p]).splitlines(),'depends':check(['modinfo','-F','depends',p])}
            p.unlink()
save('stock-module-metadata.json',stock_meta)
if any(n not in stock_meta for n in stock_order):raise ValueError('Incomplete stock module inventory')
# Compare exact OF aliases to ALL enabled nodes of native and stock DTs.
def parse_dt(d):
    magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
    if magic!=0xd00dfeed or total>len(d) or off+sz>total or strings+ss>total:raise ValueError('Invalid DT')
    pos=off;stack=[];nodes={}
    while pos<off+sz:
        token=struct.unpack_from('>I',d,pos)[0];pos+=4
        if token==1:
            end=d.index(b'\0',pos,off+sz);stack.append(d[pos:end].decode());pos=(end+4)&~3;nodes['/'.join(stack) or '/']={}
        elif token==2:stack.pop()
        elif token==3:
            n,s=struct.unpack_from('>II',d,pos);pos+=8
            if s>=ss or pos+n>off+sz:raise ValueError('Bad FDT property')
            end=d.index(b'\0',strings+s,strings+ss)
            key=d[strings+s:end].decode();nodes['/'.join(stack) or '/'][key]=d[pos:pos+n];pos=(pos+n+3)&~3
        elif token==4:continue
        elif token==9:
            if stack:raise ValueError('Unbalanced FDT')
            return nodes
        else:raise ValueError('Invalid DT token')
    raise ValueError('Missing FDT end')
def strs(raw):return [x.decode(errors='replace') for x in raw.split(b'\0') if x]
def enabled(nodes,p):
    while p in nodes:
        if strs(nodes[p].get('status',b'okay\0')) not in (['ok'],['okay']):return False
        if p=='/':return True
        p=p.rsplit('/',1)[0] or '/'
    return False
def active(raw):
    nodes=parse_dt(raw)
    return {p:{'compatible':strs(v.get('compatible',b'')),'device_type':strs(v.get('device_type',b''))}
            for p,v in nodes.items() if v.get('compatible') and enabled(nodes,p)}
nd=active(prior('K17555-fast-batch97-reports-q6mgyv5u','merged.NOT-FLASHABLE.dtb'))
sd=active(prior('K17555-fast-batch90-reports-xolXS2GN','stock-merged.dtb'))
alias_index={}
for line in (tree/'modules.alias').read_text().splitlines():
    p=line.split()
    if len(p)==3 and p[0]=='alias' and p[1].startswith('of:'):
        alias_index.setdefault(norm(p[2]),[]).append(p[1])
indices={}
def match(aliases,nodes):
    if not aliases:return []
    key=id(nodes)
    if key not in indices:
        idx={}
        for path,rec in nodes.items():
            for c in rec['compatible']:idx.setdefault(c,[]).append(path)
        indices[key]=idx
    idx=indices[key];hits=set()
    for alias in aliases:
        if not alias.startswith('of:'):continue
        tail=alias.removesuffix('C*')
        # Find literal compatible suffixes, including a compatible containing C.
        compatibles={tail[i+1:] for i,c in enumerate(tail) if c=='C' and tail[i+1:] in idx}
        for c in compatibles:
            for path in idx[c]:
                rec=nodes[path];node=path.rsplit('/',1)[-1].split('@',1)[0];typ=(rec['device_type'] or [''])[0]
                values=['of:N'+node+'T'+t+'C'+c for t in (typ,'<NULL>','')]
                if any(fnmatch.fnmatchcase(v,alias) for v in values):hits.add(path)
    return sorted(hits)
# No generic wildcard can establish a binding. Index native providers once.
native_hits={n:match(alias_index.get(n,[]),nd) for n in inventory}
# Explicit substitutions require the same DT-proven provider from FB105.
substitutions={'_qcom_scm':('/firmware/qcom_scm','qcom_scm'),
               'qcom_arm_smmu_mod':('/soc/apps-smmu@15000000','arm_smmu'),
               'gcc_yupik':('/soc/clock-controller@100000','gcc_sc7280')}
other_soc={'gcc_lahaina','gcc_shima','qnoc_lahaina','qnoc_shima','pinctrl_lahaina','pinctrl_shima',
           'phy_qcom_ufs_qmp_v4_lahaina','phy_qcom_ufs_qrbtc_sdm845'}
crypto_split={'cqhci_crypto','cqhci_crypto_qti','crypto_qti_common','crypto_qti_hwkm'}
selected=list(baseline);migration=[]
def include(n):
    if n not in selected:selected.append(n)
for n in stock_order:
    old_alias=stock_meta[n]['aliases'];sm=match(old_alias,sd);nm=match(old_alias,nd)
    entry={'stock':n,'stock_dt_matches':sm,'native_dt_matches_of_stock_alias':nm,
           'native_same_name_matches':native_hits.get(n,[]),'native':None,'decision':'REVIEW'}
    if n in substitutions:
        path,replacement=substitutions[n]
        if mapping.get(path,{}).get('selected_module')==replacement and replacement in inventory:
            entry.update(native=replacement,decision='DT_PROVEN_REPLACEMENT',evidence=path);include(replacement)
    elif n in other_soc and not nm:
        exact_evidence=any(a.startswith('of:') and a.removesuffix('C*').rsplit('C',1)[-1] and not re.search(r'[?*\[\]]',a.removesuffix('C*').rsplit('C',1)[-1]) for a in old_alias if 'C' in a.removesuffix('C*'))
        entry.update(decision='NO_ENABLED_NATIVE_DT_MATCH_OTHER_SOC' if exact_evidence else 'OTHER_SOC_ALIAS_REVIEW',
                     evidence='No exact enabled native DT match; retain in migration review only')
    elif n in baseline_set:
        entry.update(native=n,decision='ALREADY_IN_FB106')
    elif n in builtin:
        entry.update(native=n,decision='BUILTIN')
    elif n in inventory:
        if n=='sdhci_msm' and not native_hits.get(n):
            entry.update(native=n,decision='SDHCI_DISABLED_OR_UNMATCHED_REVIEW')
        elif native_hits.get(n):
            entry.update(native=n,decision='SAME_NAME_EXACT_NATIVE_DT');include(n)
        elif not alias_index.get(n):
            # A stock-listed helper/library can be carried as an offline native
            # candidate, but identical name is not proof of hardware equivalence.
            entry.update(native=n,decision='SAME_NAME_HELPER_REVIEW');include(n)
        else:
            entry.update(native=n,decision='SAME_NAME_NO_ENABLED_DT_MATCH_REVIEW')
    elif n in crypto_split:
        entry.update(decision='CRYPTO_REFACTOR_SOURCE_REVIEW',native_candidates=['qcom_ice','hwkm','ufshcd_crypto_qti','cqhci'])
    else:
        candidates=sorted({m for m,hits in native_hits.items() if set(hits)&set(nm)})
        entry['native_candidates']=candidates
        if candidates:entry['decision']='POSSIBLE_DT_REPLACEMENT_REVIEW'
    migration.append(entry)
save('stock-to-native-migration.json',migration)
save('secondary-load-list-review.json',[{'path':x['path'],'modules':x['modules'],'native_name_matches':[n for n in x['modules'] if n in inventory],
    'scope':'Separate stock list; preserve for Android init review, not silently merge into the primary storage stage'} for x in secondary])
# Record source evidence for legacy interfaces, without editing crypto or driver code.
patterns=r'cqhci_crypto|crypto_qti_common|crypto_qti_hwkm|msm_poweroff|memory_dump_v2|iommu_logger|qbt_handler|qcom_arm_smmu_mod'
rx=re.compile(patterns);hits=0
with (out/'legacy-source-evidence.txt').open('w') as f:
    for folder in ('drivers/mmc','drivers/ufs','drivers/soc/qcom','drivers/iommu','drivers/power','drivers/crypto','include/linux'):
        root0=k/folder
        if not root0.is_dir():continue
        for p in sorted(root0.rglob('*')):
            if not p.is_file() or p.suffix not in ('.c','.h') or p.stat().st_size>4*1024*1024:continue
            for i,line in enumerate(p.read_text(errors='replace').splitlines(),1):
                if rx.search(line):f.write(f'{p.relative_to(k)}:{i}: {line}\n');hits+=1
                if hits>=2000:break
            if hits>=2000:break
        if hits>=2000:break
cfg_lines=[l for l in (b/'.config').read_text().splitlines() if re.search(r'CONFIG_(MMC_CRYPTO|SCSI_UFS_CRYPTO|QCOM_INLINE_CRYPTO_ENGINE|QTI_HW_KEY_MANAGER|BLK_INLINE_ENCRYPTION|FS_ENCRYPTION|ARM_SMMU|QCOM_SCM)',l)]
(out/'storage-config-evidence.txt').write_text('\n'.join(cfg_lines)+'\n')
# Full hard/soft dependency closure for selected native modules only.
soft={}
if (tree/'modules.softdep').is_file():
    for line in (tree/'modules.softdep').read_text().splitlines():
        p=line.split()
        if len(p)<2 or p[0]!='softdep':continue
        pre=[];post=[];group=None
        for tok in p[2:]:
            if tok=='pre:':group=pre
            elif tok=='post:':group=post
            elif group is not None:group.append(norm(tok))
        soft[norm(p[1])]=(pre,post)
order=[];seen=set();visiting=set();unknown=[];cycles=[]
def add(n):
    if n in seen or n in builtin:return
    if n in visiting:cycles.append(n);return
    if n not in inventory:unknown.append(n);seen.add(n);return
    visiting.add(n);pre,post=soft.get(n,([],[]))
    for d in graph.get(n,[])+pre:add(d)
    visiting.remove(n);seen.add(n);order.append(n)
    for d in post:add(d)
for n in selected:add(n)
candidate=stage/out.name;candidate.mkdir()
flat=candidate/'primary-first-stage.NOT-FLASHABLE/lib/modules';flat.mkdir(parents=True)
files=[];names=set()
for n in order:
    rec=inventory[n];rel=pathlib.PurePosixPath(rec['path'])
    if rel.is_absolute() or '..' in rel.parts:raise ValueError('Unsafe module path')
    src=tree/rel;dst=flat/src.name
    if dst.name in names:raise ValueError('Duplicate module filename')
    names.add(dst.name);subprocess.run(['cp','--reflink=auto','-p',str(src),str(dst)],check=True)
    if digest(dst)!=rec['sha256']:raise ValueError('FB103 module hash changed '+n)
    files.append({'module':n,'file':dst.name,'sha256':rec['sha256']})
(candidate/'modules.load.PRIMARY.REVIEW.txt').write_text('\n'.join(r['file'] for r in files)+'\n')
save('native-first-stage-inventory.json',files)
decisions={}
for r in migration:decisions[r['decision']]=decisions.get(r['decision'],0)+1
pending=[r['stock'] for r in migration if 'REVIEW' in r['decision']]
summary={'kernel_release':release,'candidate':str(candidate),'stock_primary_entries':len(stock_order),
    'secondary_entries':sum(x['entries'] for x in secondary),'migration_decisions':decisions,'pending_review':pending,
    'first_stage_candidate_modules':len(order),'added_since_FB106':sorted(set(order)-baseline_set),'missing_module_dependencies':unknown,
    'module_cycles':cycles,'source_evidence_hits':hits,'old_5_4_binaries_copied':0,'build_performed':False,'source_changes':0,
    'complete_first_stage_verified':False,'android_init_integrated':False,'flash_ready':False,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('NATIVE MIGRATION CANDIDATE STAGED; LEGACY REVIEW REQUIRED; NOT FLASHABLE\n')
print(f"FB108: stock primary={len(stock_order)}; native candidate={len(order)}; pending legacy review={len(pending)}; unresolved dependencies={len(unknown)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
