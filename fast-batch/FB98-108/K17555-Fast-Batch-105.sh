#!/usr/bin/env bash
set -euo pipefail
BASE=${TAOYAO_REPORTS:-/mnt/d/TAOYAO_ROM/K17555}
STAGE=${TAOYAO_STAGE_ROOT:-/root/k9355-uz4tr4pw/K17555-FB105-FIRST-STAGE-NOT-FLASHABLE}
B=${TAOYAO_BUILD:-/root/k9355-uz4tr4pw/out}
K=${TAOYAO_KERNEL:-/root/k9355-uz4tr4pw/kernel}
mkdir -p "$BASE" "$STAGE"
OUT=$(mktemp -d "$BASE/K17555-fast-batch105-reports-XXXXXXXX")
trap 'rc=$?; tar -czf "$OUT.tar.gz" -C "$BASE" "$(basename "$OUT")"; echo "REPORT: $OUT.tar.gz"; exit "$rc"' EXIT
printf 'BLOCKED; NOT FLASHABLE\n' > "$OUT/status"
python3 - "$BASE" "$STAGE" "$B" "$K" "$OUT" >"$OUT/run.log" 2>&1 <<'PY' || { tail -n 10 "$OUT/run.log"; exit 1; }
import pathlib,sys,os,tarfile,json,hashlib,struct,fnmatch,re,collections,subprocess,shutil,time
base,stage,b,k,out=map(pathlib.Path,sys.argv[1:])
def save(name,v): (out/name).write_text(json.dumps(v,indent=2)+'\n')
def prior(batch,name):
    p=base/batch/name
    if p.is_file():return p.read_bytes()
    with tarfile.open(base/(batch+'.tar.gz'),'r:gz') as t:
        m=t.getmember(batch+'/'+name)
        if not m.isfile() or m.size>24*1024*1024:raise ValueError(name)
        return t.extractfile(m).read()
def j(batch,name):return json.loads(prior(batch,name))
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def norm(p):
    return pathlib.PurePosixPath(p).name.removesuffix('.ko').removesuffix('.o').replace('-','_')
start=time.monotonic()
fb103='K17555-fast-batch103-reports-etBhAfXY'
fb101='K17555-fast-batch101-reports-yqXHhGg6'
fb100='K17555-fast-batch100-reports-BjBg7GUq'
last=j(fb103,'summary.json'); native=j(fb101,'summary.json')
if last['module_total']!=307 or not last['depmod_pass'] or not last['external_provider_crc_pass']:
    raise ValueError('FB103 module set incomplete')
release=last['kernel_release']
if digest(b/'arch/arm64/boot/Image')!=native['image_sha256'] or digest(b/'Module.symvers')!=native['module_symvers_sha256']:
    raise ValueError('Build changed after FB103')
if (b/'.config').read_bytes()!=prior(fb100,'config.after'):raise ValueError('Configuration changed')
tree=pathlib.Path(last['candidate'])/'module-tree.NOT-FLASHABLE/lib/modules'/release
if not tree.is_dir():raise FileNotFoundError(tree)
inventory={}
for rec in j(fb101,'native-module-abi.json'):
    inventory[rec['module']]={'path':rec['path'],'sha256':rec['sha256']}
for rec in j(fb103,'external-abi.json'):
    if not rec['problems']:inventory[rec['name']]={'path':'extra/'+pathlib.Path(rec['path']).name,'sha256':rec['sha256']}
if len(inventory)!=307:raise ValueError('Module inventory mismatch')
builtin={norm(l) for l in (tree/'modules.builtin').read_text().splitlines() if l.strip()}
graph={}
for line in (tree/'modules.dep').read_text().splitlines():
    left,sep,right=line.partition(':')
    if sep:graph[norm(left)]=[norm(x) for x in right.split()]
if set(graph)!=set(inventory):raise ValueError('FB103 modules.dep differs from inventory')
# Parse flattened trees directly, with no rebuild or DT modifications.
def parse(d):
    magic,total,off,strings,_,_,_,_,ss,sz=struct.unpack_from('>10I',d)
    if magic!=0xd00dfeed or total>len(d) or off+sz>total or strings+ss>total:raise ValueError('Invalid FDT header')
    pos=off;stack=[];nodes={}
    while pos<off+sz:
        token=struct.unpack_from('>I',d,pos)[0];pos+=4
        if token==1:
            end=d.index(b'\0',pos,off+sz);stack.append(d[pos:end].decode())
            pos=(end+4)&~3;nodes['/'.join(stack) or '/']={}
        elif token==2:stack.pop()
        elif token==3:
            n,s=struct.unpack_from('>II',d,pos);pos+=8
            if s>=ss or pos+n>off+sz:raise ValueError('Invalid FDT property')
            end=d.index(b'\0',strings+s,strings+ss)
            key=d[strings+s:end].decode();nodes['/'.join(stack) or '/'][key]=d[pos:pos+n]
            pos=(pos+n+3)&~3
        elif token==4:continue
        elif token==9:
            if stack:raise ValueError('Unbalanced FDT')
            return nodes
        else:raise ValueError('Unknown FDT token')
    raise ValueError('Missing FDT end')
def strs(raw):return [x.decode(errors='replace') for x in raw.split(b'\0') if x]
def cells(raw):
    if len(raw)%4:raise ValueError('Expected cell array')
    return list(struct.unpack('>'+str(len(raw)//4)+'I',raw))
def parent(p):return p.rsplit('/',1)[0] or '/'
dtb={'native':prior('K17555-fast-batch97-reports-q6mgyv5u','merged.NOT-FLASHABLE.dtb'),
     'stock':prior('K17555-fast-batch90-reports-xolXS2GN','stock-merged.dtb')}
expected=j('K17555-fast-batch98-reports-iHn209ZR','input-sha256.json')
if {n:hashlib.sha256(v).hexdigest() for n,v in dtb.items()}!=expected:
    raise ValueError('DTB input hashes differ from FB98')
nodesets={n:parse(v) for n,v in dtb.items()}
host='/soc/ufshc@1d84000';phy='/soc/ufsphy_mem@1d87000'
roots=[host,phy]
for p in os.environ.get('TAOYAO_DT_ROOTS','').split(','):
    if p.strip() and p.strip() not in roots:roots.append(p.strip())
# Explicit DT binding arities. Do not treat arbitrary property cells as phandles.
spec={'clocks':'#clock-cells','resets':'#reset-cells','power-domains':'#power-domain-cells',
      'iommus':'#iommu-cells','interconnects':'#interconnect-cells','phys':'#phy-cells',
      'mboxes':'#mbox-cells','dmas':'#dma-cells','interrupts-extended':'#interrupt-cells',
      'pwms':'#pwm-cells','io-channels':'#io-channel-cells','thermal-sensors':'#thermal-sensor-cells'}
def walk(nodes,root_paths):
    ph={}
    for path,p in nodes.items():
        for key in ('phandle','linux,phandle'):
            if key in p:
                val=cells(p[key])[0]
                if val in ph and ph[val]!=path:raise ValueError('Duplicate phandle')
                ph[val]=path
    edges=[];issues=[];seen=set();q=collections.deque(root_paths)
    def link(src,key,dst,args,kind):
        edges.append({'consumer':src,'property':key,'supplier':dst,'args':args,'kind':kind})
        if dst not in seen:q.append(dst)
    def refs(src,key,raw,arity):
        try:a=cells(raw)
        except ValueError:issues.append({'node':src,'property':key,'reason':'not cell array'});return
        pos=0
        while pos<len(a):
            val=a[pos];pos+=1
            if val==0:continue
            if val not in ph:issues.append({'node':src,'property':key,'reason':'unresolved phandle','value':hex(val)});return
            dst=ph[val];count=0
            if arity:
                v=nodes[dst].get(arity)
                if v is None or len(v)!=4:
                    issues.append({'node':src,'property':key,'supplier':dst,'reason':'missing provider '+arity});return
                count=cells(v)[0]
            if count>32 or pos+count>len(a):
                issues.append({'node':src,'property':key,'reason':'invalid provider argument count'});return
            link(src,key,dst,a[pos:pos+count],'phandle')
            pos+=count
    while q:
        path=q.popleft()
        if path in seen:continue
        if path not in nodes:issues.append({'node':path,'reason':'missing node'});continue
        seen.add(path);p=nodes[path]
        status=strs(p.get('status',b'okay\0'))
        if status not in (['ok'],['okay']):issues.append({'node':path,'reason':'supplier or root not enabled','status':status})
        for key,raw in p.items():
            if key in spec:refs(path,key,raw,spec[key])
            elif key.endswith('-supply') or re.fullmatch(r'pinctrl-\d+',key) or key in ('nvmem-cells','memory-region','remote-endpoint','interrupt-parent','assigned-clock-parents','assigned-clocks'):
                arity='#clock-cells' if key in ('assigned-clock-parents','assigned-clocks') else None
                # reserved-memory is data ownership, not a platform driver to load.
                if key=='memory-region':continue
                if key=='remote-endpoint':continue
                refs(path,key,raw,arity)
        if 'interrupts' in p and 'interrupt-parent' not in p:
            a=parent(path)
            while a in nodes:
                if 'interrupt-parent' in nodes[a]:
                    refs(path,'inherited interrupt-parent',nodes[a]['interrupt-parent'],None);break
                if a=='/':break
                a=parent(a)
        # Regulator/pinctrl subnodes often have no compatible; parent binds the driver.
        # Avoid traversing an unrelated bus's entire peripheral set.
        if path!='/':
            a=parent(path)
            while a!='/' and a in nodes:
                comp=strs(nodes[a].get('compatible',b''))
                if comp:
                    if not set(comp)<= {'simple-bus','simple-mfd','syscon'}:
                        link(path,'provider-parent',a,[],'parent-driver')
                    break
                a=parent(a)
    report={path:{'compatible':strs(nodes[path].get('compatible',b'')),
                  'status':strs(nodes[path].get('status',b'okay\0')),
                  'device_type':strs(nodes[path].get('device_type',b''))} for path in sorted(seen)}
    return report,edges,issues
# Explicit platform context seeds for known RPMh/secure-monitor infrastructure.
# Their presence in the DT is evidence of a candidate provider, not a boot dependency proof.
def context_roots(nodes):
    return [p for p,v in nodes.items() if any(c in ('qcom,cmd-db','qcom,scm','qcom,smem') for c in strs(v.get('compatible',b'')))
            and strs(v.get('status',b'okay\0')) in (['ok'],['okay'])]
context_native=context_roots(nodesets['native'])
native_roots=list(dict.fromkeys(roots+context_native))
native_nodes,edges,issues=walk(nodesets['native'],native_roots)
stock_roots=list(dict.fromkeys([p for p in roots if p in nodesets['stock']]+context_roots(nodesets['stock'])))
stock_nodes,stock_edges,stock_issues=walk(nodesets['stock'],stock_roots)
save('dt-supplier-graph.json',{'native':{'roots':native_roots,'context_roots':context_native,'nodes':native_nodes,'edges':edges,'issues':issues},
    'stock':{'roots':stock_roots,'nodes':stock_nodes,'edges':stock_edges,'issues':stock_issues}})
# Use the actual installed Kbuild modalias tables, not guessed driver filenames.
aliases=[]
for line in (tree/'modules.alias').read_text().splitlines():
    p=line.split()
    if len(p)==3 and p[0]=='alias' and p[1].startswith('of:'):
        aliases.append((p[1],norm(p[2]),'module'))
builtin_meta=tree/'modules.builtin.modinfo'
if builtin_meta.is_file():
    for item in builtin_meta.read_bytes().replace(b'\n',b'\0').split(b'\0'):
        s=item.decode(errors='replace')
        if '.alias=of:' in s:
            name,alias=s.split('.alias=',1);aliases.append((norm(name),alias,'builtin'))
# Correct field layout for builtin aliases.
aliases=[(a,b,c) if c=='module' else (b,a,c) for a,b,c in aliases]
structural={'simple-bus','simple-mfd','syscon','fixed-clock','fixed-factor-clock','reserved-memory'}
cfg={}
for line in (b/'.config').read_text().splitlines():
    m=re.match(r'(CONFIG_\w+)=(.*)',line)
    if m:cfg[m[1]]=m[2]
def core_proof(comp):
    definitions={
      'fixed-clock':('CONFIG_COMMON_CLK','drivers/clk/clk-fixed-rate.c',r'CLK_OF_DECLARE(?:_DRIVER)?'),
      'arm,gic-v3':('CONFIG_ARM_GIC_V3','drivers/irqchip/irq-gic-v3.c',r'IRQCHIP_DECLARE'),
      'arm,psci-1.0':('CONFIG_ARM_PSCI_FW','drivers/firmware/psci/psci.c',r'psci_dt_init'),
    }
    if comp not in definitions:return None
    symbol,rel,marker=definitions[comp];p=k/rel
    if not p.is_file():return {'compatible':comp,'config':symbol,'config_value':cfg.get(symbol),'source':rel,'proof':False,'reason':'source missing'}
    lines=p.read_text(errors='replace').splitlines();hits=[i for i,line in enumerate(lines) if '"'+comp+'"' in line]
    evidence=[{'line':i+1,'text':lines[i]} for i in hits]
    text='\n'.join(lines) if comp=='arm,psci-1.0' else '\n'.join(lines[j] for i in hits for j in range(max(0,i-3),min(len(lines),i+4)))
    return {'compatible':comp,'config':symbol,'config_value':cfg.get(symbol),'source':rel,'evidence':evidence,
            'proof':cfg.get(symbol)=='y' and bool(hits) and bool(re.search(marker,text))}
rejected=[]
def matches(path,rec):
    comp=rec['compatible'];node=path.rsplit('/',1)[-1].split('@',1)[0]
    typ=(rec['device_type'] or [''])[0]
    values=['of:N'+node+'T'+t+'C'+'C'.join(comp) for t in (typ,'<NULL>','') if comp]
    values+=['of:N'+node+'T'+t+'C'+c for t in (typ,'<NULL>','') for c in comp]
    hits={}
    for pattern,name,kind in aliases:
        if not any(fnmatch.fnmatchcase(v,pattern) for v in values):continue
        # A compatible string must appear literally as the last OF alias component
        # (or before kmod's C* suffix). Generic of:N*T*C* is not a driver proof.
        exact=any(pattern.endswith('C'+c) or pattern.endswith('C'+c+'C*') for c in comp)
        if not exact:
            rejected.append({'node':path,'module':name,'alias':pattern,'reason':'no literal matching compatible'})
            continue
        hits.setdefault((name,kind),[]).append(pattern)
    return [{'module':name,'kind':kind,'aliases':sorted(set(patterns))} for (name,kind),patterns in sorted(hits.items())]
mapping={};selected=set();unresolved=[];ambiguous=[];core_evidence={}
for path,rec in native_nodes.items():
    comp=rec['compatible']; hits=matches(path,rec)
    mod=[h['module'] for h in hits if h['kind']=='module' and h['module'] in inventory]
    built=[h['module'] for h in hits if h['kind']=='builtin']
    status='UNRESOLVED'; chosen=None
    if not comp:status='PARENT_OR_DATA_NODE'
    elif len(set(mod))==1 and not built:
        chosen=mod[0];selected.add(chosen);status='MODULE'
    elif built and not mod:status='BUILTIN_ALIAS'
    elif len(set(mod))>1 or (mod and built):status='AMBIGUOUS';ambiguous.append(path)
    else:
        evidence=[ev for c in comp if (ev:=core_proof(c)) is not None]
        if evidence:core_evidence[path]=evidence
        if any(e['proof'] for e in evidence):status='CORE_BUILTIN_SOURCE'
        elif set(comp)<=structural:status='STRUCTURAL_OR_CORE_REVIEW';unresolved.append(path)
        else:unresolved.append(path)
    mapping[path]={'compatible':comp,'matches':hits,'status':status,'selected_module':chosen}
save('dt-driver-mapping.json',mapping)
save('rejected-generic-aliases.json',rejected)
save('builtin-core-evidence.json',core_evidence)
fb104='K17555-fast-batch104-reports-etwyZykv'
prev104=j(fb104,'summary.json')
old_modules={r['module'] for r in j(fb104,'first-stage-module-inventory.json')}
if prev104['native_dt_nodes']!=len(native_nodes) or prev104['native_dt_edges']!=len(edges):
    raise ValueError('DT supplier graph differs from FB104')
# Frame a module load plan from the verified UFS closure plus DT suppliers.
# DT supplier relationships are probe relationships, not necessarily ELF load order;
# host/PHY reset cycles remain in the graph for review rather than being bypassed.
closure=j(fb100,'ufs-module-closure.json'); requested=[]
for name in sorted(selected)+closure['order']:
    if name not in requested:requested.append(name)
stock_load=os.environ.get('TAOYAO_STOCK_LOAD')
stock_names=[]
if stock_load:
    p=pathlib.Path(stock_load)
    if not p.is_file() or p.stat().st_size>1024*1024:raise ValueError('Invalid stock manifest path')
    for line in p.read_text(errors='replace').splitlines():
        content=line.split('#',1)[0].strip()
        if content:
            if not re.fullmatch(r'[A-Za-z0-9_./+-]+',content):raise ValueError('Invalid stock module entry')
            name=norm(content)
            if name not in stock_names:stock_names.append(name)
    requested=stock_names+[n for n in requested if n not in stock_names]
save('stock-manifest-review.json',{'provided':bool(stock_load),'path':stock_load,'entry_count':len(stock_names),
    'matching_native_names':[n for n in stock_names if n in inventory or n in builtin],
    'unresolved_stock_names':[n for n in stock_names if n not in inventory and n not in builtin]})
# Include actual ELF hard dependencies and softdeps. Preserve prior plan when possible.
soft={}
sp=tree/'modules.softdep'
if sp.is_file():
    for line in sp.read_text().splitlines():
        t=line.split()
        if len(t)<2 or t[0]!='softdep':continue
        pre=[];post=[];group=None
        for tok in t[2:]:
            if tok=='pre:':group=pre
            elif tok=='post:':group=post
            elif group is not None:group.append(norm(tok))
        soft[norm(t[1])]=(pre,post)
order=[];seen=set();visiting=set();unknown=[];cycles=[]
def add(n):
    if n in seen or n in builtin:return
    if n in visiting:cycles.append(n);return
    if n not in inventory:unknown.append(n);seen.add(n);return
    visiting.add(n);pre,post=soft.get(n,([],[]))
    for dep in graph.get(n,[])+pre:add(dep)
    visiting.remove(n);seen.add(n);order.append(n)
    for dep in post:add(dep)
for n in requested:add(n)
candidate=stage/out.name;candidate.mkdir()
fst=candidate/'first-stage-suppliers.NOT-FLASHABLE/lib/modules';fst.mkdir(parents=True)
if not shutil.which('cp'):raise RuntimeError('cp missing')
module_files=[];flat=set()
for n in order:
    rec=inventory[n];rel=pathlib.PurePosixPath(rec['path'])
    if rel.is_absolute() or '..' in rel.parts:raise ValueError('Unsafe module path')
    src=tree/rel;dst=fst/src.name
    if dst.name in flat:raise ValueError('Duplicate flat module filename')
    flat.add(dst.name)
    subprocess.run(['cp','--reflink=auto','-p',str(src),str(dst)],check=True)
    if digest(dst)!=rec['sha256']:raise ValueError(f'FB103 module changed: {n}')
    module_files.append({'module':n,'file':dst.name,'sha256':rec['sha256']})
(candidate/'modules.load.FIRST-STAGE.REVIEW.txt').write_text('\n'.join(r['file'] for r in module_files)+'\n')
(candidate/'modules.dep.FIRST-STAGE.REVIEW.txt').write_text('\n'.join(pathlib.Path(inventory[n]['path']).name+': '+' '.join(pathlib.Path(inventory[d]['path']).name for d in graph.get(n,[]) if d in order) for n in order)+'\n')
save('first-stage-module-inventory.json',module_files)
summary={'kernel_release':release,'candidate':str(candidate),'native_module_inventory':len(inventory),
    'native_dt_nodes':len(native_nodes),'native_dt_edges':len(edges),'native_dt_issues':len(issues),
    'stock_dt_nodes':len(stock_nodes),'stock_dt_edges':len(stock_edges),
    'unique_dt_modules':len(selected),'rejected_generic_aliases':len(rejected),'core_source_proven_nodes':sum(r['status']=='CORE_BUILTIN_SOURCE' for r in mapping.values()),'dt_unresolved_nodes':unresolved,'dt_ambiguous_nodes':ambiguous,
    'ufs_baseline_modules':len(closure['order']),'first_stage_candidate_modules':len(order),
    'additional_modules':sorted(set(order)-set(closure['order'])),'removed_since_fb104':sorted(old_modules-set(order)),'added_since_fb104':sorted(set(order)-old_modules),'camera_in_candidate':'camera' in order,'unknown_module_names':unknown,'module_cycles':cycles,
    'stock_manifest_provided':bool(stock_load),'complete_first_stage_verified':False,
    'root_mount_verified':False,'runtime_verified':False,'build_performed':False,'source_changes':0,'device_writes':0,
    'flash_ready':False,'elapsed_seconds':round(time.monotonic()-start,1)}
save('summary.json',summary)
(out/'status').write_text('EXACT DT ALIAS CANDIDATE STAGED; MANIFEST AND HARDWARE REVIEW; NOT FLASHABLE\n')
print(f"FB105: DT suppliers={len(native_nodes)}; edges={len(edges)}; first-stage candidate={len(order)}; unresolved DT={len(unresolved)}; ambiguous DT={len(ambiguous)}")
PY
cat "$OUT/run.log"
echo 'NOT FLASHABLE'
