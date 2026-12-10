#!/usr/bin/env python3
"""Exact-source per-host frequency ownership and QoS teardown tests."""
import pathlib,sys,tempfile,subprocess
s=pathlib.Path(sys.argv[1]).read_text()
h=pathlib.Path(sys.argv[2]).read_text()
def fn(a):
 i=s.index(a);return s[i:s.index('\n}',i)+2]
parts=[fn(a) for a in ['static void ufs_qcom_qos_barrier(','static int ufs_qcom_mod_min_cpufreq(struct cpu_freq_info *info, s32 new_val)\n{','static int ufs_qcom_release_freq_qos(','static bool ufs_qcom_try_cpufreq_qos_init(','static void ufs_qcom_qos_teardown(']]
assert 'struct freq_qos_request min_req;' in h
assert 'per_cpu(qos_min_req' not in s and 'DEFINE_PER_CPU(struct freq_qos_request, qos_min_req)' not in s
assert 'ufs_qcom_qos_teardown(host);' in fn('static void ufs_qcom_exit(struct ufs_hba *hba)\n{')
submit=fn('static void ufs_qcom_qos(struct ufs_hba *hba, int tag)\n{')
assert submit.index('spin_lock_irqsave') < submit.index('cpu_to_group(') < submit.index('queue_work(') < submit.index('spin_unlock_irqrestore')
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
typedef int32_t s32;
#define FREQ_QOS_MIN 1
#define FREQ_QOS_MIN_DEFAULT_VALUE 0
struct device{int dummy;};
struct ufs_hba{struct device *dev;};
struct freq_qos_request{bool active;int vote,cpu;};
struct cpu_freq_info{unsigned int first_cpu,min_cpu_scale_freq,max_cpu_scale_freq;struct freq_qos_request min_req;};
struct cpufreq_policy{struct {unsigned int min_freq,max_freq;} cpuinfo;int constraints;};
struct work_struct{bool pending;};
struct delayed_work{bool pending;};
struct qos_cpu_group{struct work_struct vwork;int *qos_req,*votes;};
struct ufs_qcom_qos_req{struct qos_cpu_group *qcg;int num_groups;void *workq;};
struct ufs_qcom_host{struct ufs_hba *hba;struct cpu_freq_info *cpu_info;int num_cpus;bool cpufreq_qos_ready,cpufreq_dis,qos_stopping,qos_suspended,qos_blocked;int qos_admission_lock;struct ufs_qcom_qos_req *ufs_qos;struct delayed_work fwork;};
static struct cpufreq_policy policies[3];
static bool online[3];
static int cpu_lock,gets,puts,add_calls,remove_calls,add_fail,remove_fail,policy_fail,active,logs,cancels,destroys,group_removes,group_fail;
static struct ufs_qcom_host *tearing;
#define dev_dbg(...) ((void)0)
#define dev_err(...) do{logs++;}while(0)
#define spin_lock_irqsave(l,f) do{assert(!*(l));*(l)=1;(f)=0;}while(0)
#define spin_unlock_irqrestore(l,f) do{assert(*(l));*(l)=0;(void)(f);}while(0)
static void cpus_read_lock(void){assert(!cpu_lock);cpu_lock=1;}
static void cpus_read_unlock(void){assert(cpu_lock);cpu_lock=0;}
static bool cpu_online(unsigned int cpu){assert(cpu_lock&&cpu<3);return online[cpu];}
static bool freq_qos_request_active(struct freq_qos_request *r){return r->active;}
static int freq_qos_update_request(struct freq_qos_request *r,s32 v){assert(cpu_lock&&r->active&&online[r->cpu]);r->vote=v;return 1;}
static struct cpufreq_policy *cpufreq_cpu_get(unsigned int cpu){assert(cpu<3);gets++;if(gets==policy_fail||!online[cpu])return NULL;return &policies[cpu];}
static void cpufreq_cpu_put(struct cpufreq_policy *p){assert(p);puts++;}
static int freq_qos_add_request(int *c,struct freq_qos_request *r,int t,int v){assert(t==FREQ_QOS_MIN&&!r->active);add_calls++;if(add_calls==add_fail)return -EIO;r->cpu=*c;r->vote=v;r->active=true;active++;return 1;}
static int freq_qos_remove_request(struct freq_qos_request *r){assert(r->active);remove_calls++;if(remove_calls==remove_fail)return -EAGAIN;r->active=false;active--;return 1;}
static void cancel_delayed_work_sync(struct delayed_work *w){assert(tearing->qos_stopping&&!tearing->qos_admission_lock);w->pending=false;cancels++;}
static void cancel_work_sync(struct work_struct *w){assert(tearing->qos_stopping&&!tearing->qos_admission_lock);w->pending=false;cancels++;}
static void destroy_workqueue(void *w){assert(w&&tearing->qos_stopping&&cancels==3&&!tearing->fwork.pending);destroys++;}
static int remove_group_qos(struct qos_cpu_group *g){assert(destroys&&!g->vwork.pending);group_removes++;return group_removes==group_fail?-EIO:0;}
#define kfree(p) free(p)
'''
pre=pre.replace('gets,puts,','gets,policy_puts,').replace('puts++;','policy_puts++;')
post=r'''
static struct device dev;
static struct ufs_hba hba={&dev};
static struct ufs_qcom_host a,b;
static struct cpu_freq_info ai[2],bi[2];
static void reset(void){
 a=(struct ufs_qcom_host){.hba=&hba,.cpu_info=ai,.num_cpus=2};
 b=(struct ufs_qcom_host){.hba=&hba,.cpu_info=bi,.num_cpus=2};
 for(int i=0;i<2;i++){ai[i]=(struct cpu_freq_info){.first_cpu=i};bi[i]=(struct cpu_freq_info){.first_cpu=i};}
 for(int i=0;i<3;i++){online[i]=true;policies[i]=(struct cpufreq_policy){.cpuinfo={100,200},.constraints=i};}
 cpu_lock=gets=policy_puts=add_calls=remove_calls=add_fail=remove_fail=policy_fail=active=logs=cancels=destroys=group_removes=group_fail=0;tearing=&a;
}
static void attach(void){
 struct ufs_qcom_qos_req *q=calloc(1,sizeof(*q));q->qcg=calloc(2,sizeof(*q->qcg));q->num_groups=2;q->workq=(void*)1;
 for(int i=0;i<2;i++){q->qcg[i].qos_req=malloc(sizeof(int));q->qcg[i].votes=malloc(sizeof(int));q->qcg[i].vwork.pending=true;}
 a.ufs_qos=q;a.fwork.pending=true;
}
int main(void){
 reset();assert(ufs_qcom_try_cpufreq_qos_init(&a)&&active==2&&gets==policy_puts&&a.cpufreq_qos_ready);assert(ufs_qcom_try_cpufreq_qos_init(&a)&&add_calls==2);assert(!ufs_qcom_release_freq_qos(&a)&&!active&&!a.cpufreq_qos_ready);puts("PASS init idempotent and release");
 reset();assert(ufs_qcom_try_cpufreq_qos_init(&a)&&ufs_qcom_try_cpufreq_qos_init(&b)&&active==4);assert(ufs_qcom_mod_min_cpufreq(&ai[0],200)==1&&ai[0].min_req.vote==200&&bi[0].min_req.vote==0);assert(!ufs_qcom_release_freq_qos(&a)&&active==2&&b.cpufreq_qos_ready&&bi[0].min_req.active);assert(!ufs_qcom_release_freq_qos(&b)&&!active);puts("PASS two controllers isolated");
 reset();assert(ufs_qcom_try_cpufreq_qos_init(&a));add_fail=4;assert(!ufs_qcom_try_cpufreq_qos_init(&b)&&active==2&&a.cpufreq_qos_ready&&!b.cpufreq_qos_ready);assert(!bi[0].min_req.active&&ai[0].min_req.active);assert(!ufs_qcom_release_freq_qos(&a));puts("PASS failed second host leaves first untouched");
 reset();add_fail=2;assert(!ufs_qcom_try_cpufreq_qos_init(&a)&&!active&&!a.cpufreq_dis);assert(ufs_qcom_try_cpufreq_qos_init(&a)&&active==2);assert(!ufs_qcom_release_freq_qos(&a));puts("PASS transient add error retries");
 reset();policy_fail=4;assert(!ufs_qcom_try_cpufreq_qos_init(&a)&&!active&&gets==policy_puts+1);puts("PASS policy unavailable during registration");
 reset();online[1]=false;assert(!ufs_qcom_try_cpufreq_qos_init(&a)&&!active&&!add_calls);online[1]=true;assert(ufs_qcom_try_cpufreq_qos_init(&a));online[1]=false;assert(ufs_qcom_mod_min_cpufreq(&ai[1],200)==-EAGAIN&&!cpu_lock);assert(!ufs_qcom_release_freq_qos(&a)&&!active);puts("PASS offline retry and release");
 reset();assert(ufs_qcom_try_cpufreq_qos_init(&a));remove_fail=1;assert(ufs_qcom_release_freq_qos(&a)==-EAGAIN&&active==1&&ai[0].min_req.active&&!ai[1].min_req.active);assert(!ufs_qcom_release_freq_qos(&a)&&!active);puts("PASS first cleanup error and retry");
 reset();add_fail=2;remove_fail=1;assert(!ufs_qcom_try_cpufreq_qos_init(&a)&&active==1);assert(ufs_qcom_try_cpufreq_qos_init(&a)&&active==2&&add_calls==3);assert(!ufs_qcom_release_freq_qos(&a));puts("PASS retained own request reused after rollback failure");
 reset();attach();assert(ufs_qcom_try_cpufreq_qos_init(&a)&&ufs_qcom_try_cpufreq_qos_init(&b));ufs_qcom_qos_teardown(&a);assert(a.qos_stopping&&!a.ufs_qos&&a.cpufreq_dis&&active==2&&cancels==3&&destroys==1&&group_removes==2);assert(!ufs_qcom_release_freq_qos(&b));puts("PASS teardown drains and destroys only own queue and requests");
 reset();attach();a.cpufreq_dis=true;ufs_qcom_qos_teardown(&a);assert(cancels==3&&destroys==1&&!a.ufs_qos);puts("PASS disabled frequency worker still drained");
 reset();ufs_qcom_qos_teardown(&a);assert(a.qos_stopping&&a.cpufreq_dis&&!cancels&&!destroys);puts("PASS absent QoS teardown");
 reset();attach();int *retained=a.ufs_qos->qcg[0].qos_req;group_fail=1;ufs_qcom_qos_teardown(&a);assert(logs==1&&group_removes==2&&!a.ufs_qos);free(retained);puts("PASS failed group removal retains backing memory");
 puts("12 frequency ownership and teardown host checks PASS; CPUHP and policy lifetime remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
 p.write_text(pre+'\n'.join(parts)+'\n'+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True,timeout=10)
