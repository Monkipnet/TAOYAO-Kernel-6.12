#!/usr/bin/env python3
"""Exact-source QoS admission and partial group allocation/registration tests."""
import pathlib,sys,tempfile,subprocess
s=pathlib.Path(sys.argv[1]).read_text()
def fn(a):
 i=s.index(a);return s[i:s.index('\n}',i)+2]
parts=[fn(a) for a in ['static void ufs_qcom_qos_barrier(','static bool ufs_qcom_qos_admitted(','static void ufs_qcom_queue_freq_work(','static int add_group_qos(','static int remove_group_qos(','static int ufs_qcom_setup_qos(']]
assert s.count('queue_delayed_work(host->ufs_qos->workq, &host->fwork,')==1
assert 'spin_lock_init(&host->qos_admission_lock);' in s
assert 'ufs_qcom_qos_barrier(host, true, true, true);' in s
assert 'ufs_qcom_qos_barrier(host, true, -1, false);' in s
assert 'ufs_qcom_qos_barrier(host, false, -1, false);' in s
assert 'if (ufs_qcom_qos_admitted(host))\n\t\tqueue_work(' in s
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#define S32_MAX INT32_MAX
#define GFP_KERNEL 0
#define DEV_PM_QOS_RESUME_LATENCY 1
enum constraint {QOS_PERF};
struct device{int dummy;};
struct work_struct{int init;};
struct delayed_work{int init;};
struct ufs_qcom_host;
struct ufs_hba{struct device *dev;struct ufs_qcom_host *host;};
struct dev_pm_qos_request{bool active;};
struct mask{unsigned long bits[1];};
struct qos_cpu_group{struct mask mask;struct ufs_qcom_host *host;struct dev_pm_qos_request *qos_req;int vote_lock,curr_vote;struct work_struct vwork;};
struct ufs_qcom_qos_req{struct qos_cpu_group *qcg;int num_groups;void *workq;};
struct ufs_qcom_host{struct ufs_hba *hba;struct ufs_qcom_qos_req *ufs_qos;int qos_admission_lock,therm_mitigation,boost_monitor_timer;bool qos_stopping,qos_suspended,qos_blocked,cpufreq_dis;struct delayed_work fwork;};
static int allocs,alloc_fail,adds,add_fail,removes,remove_fail,frees,active,queued,logs,init_calls;
static bool workq_fail;
#define dev_dbg(...) ((void)0)
#define dev_err(...) do{logs++;}while(0)
#define spin_lock_irqsave(l,f) do{assert(!*(l));*(l)=1;(f)=0;}while(0)
#define spin_unlock_irqrestore(l,f) do{assert(*(l));*(l)=0;(void)(f);}while(0)
#define atomic_read(p) (*(p))
#define msecs_to_jiffies(x) (x)
#define for_each_cpu(cpu,m) for((cpu)=0;(cpu)<(int)(m)->bits[0];(cpu)++)
#define cpumask_weight(m) ((m)->bits[0])
#define INIT_WORK(w,fn) ((w)->init=1)
#define INIT_DELAYED_WORK(w,fn) ((w)->init=1)
static void mutex_init(int *m){*m=0;}
static void *kcalloc(size_t n,size_t z,int f){(void)f;allocs++;if(allocs==alloc_fail)return NULL;return calloc(n,z);}
static void kfree(void *p){struct dev_pm_qos_request *r=p;for(int i=0;i<2;i++)assert(!r[i].active);frees++;free(p);}
static int get_cpu_device(int cpu){return cpu;}
static int dev_pm_qos_add_request(int dev,struct dev_pm_qos_request *r,int typ,int vote){(void)dev;(void)typ;(void)vote;adds++;if(adds==add_fail)return -EIO;assert(!r->active);r->active=true;active++;return 1;}
static bool dev_pm_qos_request_active(struct dev_pm_qos_request *r){return r->active;}
static int dev_pm_qos_remove_request(struct dev_pm_qos_request *r){removes++;if(removes==remove_fail)return -EAGAIN;assert(r->active);r->active=false;active--;return 1;}
static void *create_singlethread_workqueue(const char *n){(void)n;return workq_fail?NULL:(void *)1;}
static struct ufs_qcom_host *ufshcd_get_variant(struct ufs_hba *h){return h->host;}
static bool ufs_qcom_try_cpufreq_qos_init(struct ufs_qcom_host *h){assert(h->fwork.init);init_calls++;return true;}
static void queue_delayed_work(void *q,struct delayed_work *w,int d){assert(q&&w->init);(void)d;queued++;}
'''
post=r'''
static struct device dev;
static struct ufs_hba h;
static struct ufs_qcom_host host;
static struct qos_cpu_group g[2];
static struct ufs_qcom_qos_req qr;
static void reset(void){
 h=(struct ufs_hba){&dev,&host};
 qr=(struct ufs_qcom_qos_req){g,2,NULL};
 host=(struct ufs_qcom_host){.hba=&h,.ufs_qos=&qr};
 for(int i=0;i<2;i++)g[i]=(struct qos_cpu_group){.mask={{2}},.host=&host};
 allocs=alloc_fail=adds=add_fail=removes=remove_fail=frees=active=queued=logs=init_calls=0;workq_fail=false;
}
static void cleanup(void){for(int i=0;i<2;i++)if(g[i].qos_req){assert(!remove_group_qos(&g[i]));kfree(g[i].qos_req);g[i].qos_req=NULL;}assert(!active);}
int main(void){
 reset();assert(!ufs_qcom_setup_qos(&h)&&active==4&&init_calls==1);ufs_qcom_queue_freq_work(&host);assert(queued==1&&!host.qos_admission_lock);cleanup();puts("PASS successful setup and queue");
 reset();alloc_fail=1;assert(ufs_qcom_setup_qos(&h)==-ENOMEM&&!active&&!frees);puts("PASS first allocation failure");
 reset();alloc_fail=2;assert(ufs_qcom_setup_qos(&h)==-ENOMEM&&!active&&frees==1);puts("PASS later allocation cleans prior group");
 reset();add_fail=2;assert(ufs_qcom_setup_qos(&h)==-EIO&&!active&&frees==1&&removes==1);puts("PASS first group partial registration cleanup");
 reset();add_fail=4;assert(ufs_qcom_setup_qos(&h)==-EIO&&!active&&frees==2&&removes==3);puts("PASS later group partial registration cleanup");
 reset();workq_fail=true;assert(ufs_qcom_setup_qos(&h)==-ENOMEM&&!active&&frees==2&&!init_calls);puts("PASS queue allocation failure");
 reset();add_fail=4;remove_fail=1;assert(ufs_qcom_setup_qos(&h)==-EIO&&active==1&&frees==1&&removes==3&&g[0].qos_req);cleanup();puts("PASS failed removal retains backing memory");
 reset();assert(!ufs_qcom_setup_qos(&h));ufs_qcom_qos_barrier(&host,true,-1,false);ufs_qcom_queue_freq_work(&host);assert(!queued);ufs_qcom_qos_barrier(&host,false,-1,false);ufs_qcom_queue_freq_work(&host);assert(queued==1);cleanup();puts("PASS suspend closes and resume opens");
 reset();assert(!ufs_qcom_setup_qos(&h));ufs_qcom_qos_barrier(&host,true,true,false);ufs_qcom_qos_barrier(&host,false,-1,false);ufs_qcom_queue_freq_work(&host);assert(!queued);ufs_qcom_qos_barrier(&host,-1,false,false);ufs_qcom_queue_freq_work(&host);assert(queued==1);cleanup();puts("PASS independent clock barrier");
 reset();assert(!ufs_qcom_setup_qos(&h));ufs_qcom_qos_barrier(&host,true,true,true);ufs_qcom_qos_barrier(&host,false,false,false);ufs_qcom_queue_freq_work(&host);assert(!queued&&host.qos_stopping);cleanup();puts("PASS stopping latch never reopens");
 reset();assert(!ufs_qcom_setup_qos(&h));host.therm_mitigation=1;ufs_qcom_queue_freq_work(&host);assert(!queued);host.therm_mitigation=0;host.cpufreq_dis=true;ufs_qcom_queue_freq_work(&host);assert(!queued);cleanup();puts("PASS disabled or thermal frequency work rejected");
 reset();ufs_qcom_queue_freq_work(&host);assert(!queued);host.ufs_qos=NULL;ufs_qcom_queue_freq_work(&host);assert(!queued);puts("PASS absent queue and QoS rejected");
 puts("12 QoS lifecycle host checks PASS; full removal ownership and real concurrency remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
 p.write_text(pre+'\n'.join(parts)+'\n'+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-variable','-Wno-sign-compare','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True,timeout=10)
