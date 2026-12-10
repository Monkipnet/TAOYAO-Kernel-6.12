#!/usr/bin/env python3
"""Exact-source CPUHP lifecycle and host registry tests; no kernel scheduling claim."""
import pathlib,sys,tempfile,subprocess
s=pathlib.Path(sys.argv[1]).read_text()
h=pathlib.Path(sys.argv[2]).read_text()
def fn(a):
 i=s.index(a);return s[i:s.index('\n}',i)+2]
parts=[fn(a) for a in ['static int ufs_qcom_cpu_online(unsigned int cpu, struct hlist_node *node)\n{','static int ufs_qcom_register_esi_hotplug(','static void ufs_qcom_unregister_esi_hotplug(','static void ufs_qcom_save_host_ptr(','static void ufs_qcom_clear_host_ptr(','static bool ufs_qcom_primary_ready(']]
assert 'struct hlist_node esi_hp_node;' in h
assert 'INIT_HLIST_NODE(&host->esi_hp_node);' in s
assert 'mutex_init(&host->esi_hp_lock);' in s
assert 'cpuhp_setup_state_nocalls(CPUHP_AP_ONLINE_DYN' not in s
for anchor,stop in [('static void ufs_qcom_exit(struct ufs_hba *hba)\n{','ufs_qcom_qos_teardown(host);'),('static void ufs_qcom_remove(struct platform_device *pdev)\n{','ufshcd_remove(hba);')]:
 f=fn(anchor)
 assert f.index('ufs_qcom_unregister_esi_hotplug(host);')<f.index(stop)
 assert f.index('ufs_qcom_clear_host_ptr(host);')<f.index(stop)
assert '!ufs_qcom_primary_ready()' in fn('static int ufs_qcom_probe(struct platform_device *pdev)\n{')
assert 'kfree(host->cpu_info)' not in fn('static void ufs_qcom_qos_init(struct ufs_hba *hba)\n{')
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <errno.h>
#define MAX_UFS_QCOM_HOSTS 2
#define CPUHP_AP_ONLINE_DYN 100
#define READ_ONCE(x) (x)
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
struct device {void *of_node;int alias;};
struct hlist_node {int attached;};
struct ufs_qcom_host;
struct ufs_hba {struct device *dev;struct ufs_qcom_host *host;int luns_avail,affinity_calls;};
struct ufs_qcom_host {struct ufs_hba *hba;struct hlist_node esi_hp_node;int esi_hp_lock,esi_hp_state;bool esi_hp_stopping;};
static struct ufs_qcom_host *ufs_qcom_hosts[MAX_UFS_QCOM_HOSTS];
static int ufs_qcom_hosts_lock,setup_err,add_err,setup_calls,add_calls,remove_calls,free_calls,log_calls;
static bool stub;
struct state {bool allocated;struct hlist_node *node;int (*cb)(unsigned int,struct hlist_node *);};
static struct state states[8];
#define dev_err(...) do{log_calls++;}while(0)
static void mutex_lock(int *l){assert(!*l);*l=1;}
static void mutex_unlock(int *l){assert(*l);*l=0;}
static struct state *slot(int n){assert(n>=100&&n<108);return &states[n-100];}
static int cpuhp_setup_state_multi(int n,const char *name,int (*cb)(unsigned int,struct hlist_node *),void *down){
 assert(n==100&&name&&cb&&!down);setup_calls++;
 if(setup_err)return setup_err;
 if(stub)return 0;
 for(int i=0;i<8;i++)if(!states[i].allocated){states[i]=(struct state){.allocated=true,.cb=cb};return i+100;}
 return -ENOSPC;
}
static int cpuhp_state_add_instance_nocalls(int n,struct hlist_node *node){struct state *st=slot(n);assert(st->allocated&&!st->node&&!node->attached);add_calls++;if(add_err)return add_err;st->node=node;node->attached=1;return 0;}
static int cpuhp_state_remove_instance_nocalls(int n,struct hlist_node *node){struct state *st=slot(n);assert(st->allocated&&st->node==node&&node->attached);remove_calls++;st->node=NULL;node->attached=0;return 0;}
static void cpuhp_remove_multi_state(int n){struct state *st=slot(n);assert(st->allocated&&!st->node);free_calls++;*st=(struct state){0};}
static void ufs_qcom_set_esi_affinity_hint(struct ufs_hba *h){assert(h);h->affinity_calls++;}
static struct ufs_qcom_host *ufshcd_get_variant(struct ufs_hba *h){return h->host;}
static int of_alias_get_id(void *p,const char *n){assert(n);return ((struct device*)p)->alias;}
'''
post=r'''
static struct device da,db;
static struct ufs_hba ha,hb;
static struct ufs_qcom_host a,b;
static void reset(void){
 for(int i=0;i<8;i++)states[i]=(struct state){0};
 for(int i=0;i<2;i++)ufs_qcom_hosts[i]=NULL;
 ufs_qcom_hosts_lock=setup_err=add_err=setup_calls=add_calls=remove_calls=free_calls=log_calls=0;stub=false;
 da=(struct device){.of_node=&da,.alias=1};db=(struct device){.of_node=&db,.alias=2};
 ha=(struct ufs_hba){.dev=&da,.host=&a};hb=(struct ufs_hba){.dev=&db,.host=&b};
 a=(struct ufs_qcom_host){.hba=&ha};b=(struct ufs_qcom_host){.hba=&hb};
}
static void emit(int n){struct state *st=slot(n);assert(st->allocated&&st->node);assert(!st->cb(0,st->node));}
int main(void){
 reset();assert(!ufs_qcom_register_esi_hotplug(&a)&&a.esi_hp_state==100&&a.esi_hp_node.attached&&!a.esi_hp_lock);emit(100);assert(ha.affinity_calls==1&&!hb.affinity_calls);ufs_qcom_unregister_esi_hotplug(&a);assert(remove_calls==1&&free_calls==1&&!a.esi_hp_state&&!a.esi_hp_node.attached);puts("PASS registration callback and synchronous detach");
 reset();assert(!ufs_qcom_register_esi_hotplug(&a)&&!ufs_qcom_register_esi_hotplug(&b));emit(a.esi_hp_state);emit(b.esi_hp_state);assert(ha.affinity_calls==1&&hb.affinity_calls==1);ufs_qcom_unregister_esi_hotplug(&a);emit(b.esi_hp_state);assert(hb.affinity_calls==2&&ha.affinity_calls==1);ufs_qcom_unregister_esi_hotplug(&b);assert(remove_calls==2&&free_calls==2);puts("PASS distinct controller callbacks");
 reset();assert(!ufs_qcom_register_esi_hotplug(&a)&&!ufs_qcom_register_esi_hotplug(&a)&&setup_calls==1&&add_calls==1);ufs_qcom_unregister_esi_hotplug(&a);ufs_qcom_unregister_esi_hotplug(&a);assert(remove_calls==1&&free_calls==1);puts("PASS registration and teardown idempotence");
 reset();setup_err=-ENOSPC;assert(ufs_qcom_register_esi_hotplug(&a)==-ENOSPC&&!a.esi_hp_state&&!add_calls&&!free_calls&&!a.esi_hp_lock);setup_err=0;assert(!ufs_qcom_register_esi_hotplug(&a));ufs_qcom_unregister_esi_hotplug(&a);puts("PASS dynamic state failure and retry");
 reset();add_err=-EINVAL;assert(ufs_qcom_register_esi_hotplug(&a)==-EINVAL&&!a.esi_hp_state&&free_calls==1&&!remove_calls&&!a.esi_hp_node.attached);add_err=0;assert(!ufs_qcom_register_esi_hotplug(&a));ufs_qcom_unregister_esi_hotplug(&a);puts("PASS failed instance registration releases state");
 reset();stub=true;assert(!ufs_qcom_register_esi_hotplug(&a)&&!a.esi_hp_state&&!add_calls);ufs_qcom_unregister_esi_hotplug(&a);assert(!remove_calls&&!free_calls);puts("PASS no-hotplug stub path");
 reset();ufs_qcom_unregister_esi_hotplug(&a);assert(ufs_qcom_register_esi_hotplug(&a)==-ESHUTDOWN&&!setup_calls&&!a.esi_hp_lock);puts("PASS permanent removal latch");
 reset();assert(!ufs_qcom_primary_ready());ufs_qcom_save_host_ptr(&ha);assert(!ufs_qcom_primary_ready());ha.luns_avail=1;assert(ufs_qcom_primary_ready());ufs_qcom_clear_host_ptr(&a);assert(!ufs_qcom_primary_ready()&&!ufs_qcom_hosts_lock);puts("PASS primary registry readiness and clear");
 reset();ufs_qcom_save_host_ptr(&ha);ufs_qcom_save_host_ptr(&hb);ufs_qcom_clear_host_ptr(&a);assert(!ufs_qcom_hosts[0]&&ufs_qcom_hosts[1]==&b);ufs_qcom_clear_host_ptr(&b);assert(!ufs_qcom_hosts[1]);puts("PASS clear only matching host");
 reset();da.alias=0;ufs_qcom_save_host_ptr(&ha);da.alias=3;ufs_qcom_save_host_ptr(&ha);assert(log_calls==2&&!ufs_qcom_hosts[0]&&!ufs_qcom_hosts[1]);da.of_node=NULL;ufs_qcom_save_host_ptr(&ha);assert(log_calls==2);puts("PASS invalid alias and missing DT");
 puts("10 CPUHP lifetime and registry host checks PASS; kernel concurrency and policy lifetime remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
 p.write_text(pre+'\n'.join(parts)+'\n'+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True,timeout=10)
