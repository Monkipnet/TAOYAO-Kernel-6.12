#!/usr/bin/env python3
"""Exact-source ICC and QoS partial transaction host tests."""
import pathlib,subprocess,tempfile,sys
s=pathlib.Path(sys.argv[1]).read_text()
hdr=pathlib.Path(sys.argv[2]).read_text()
def fn(a):
 i=s.index(a);return s[i:s.index('\n}',i)+2]
funcs=[fn(x) for x in ['static int ufs_qcom_mod_min_cpufreq(unsigned int cpu, s32 new_val)\n{','static int ufs_qcom_icc_set_bw(','static int ufs_qcom_update_qos_constraints(struct qos_cpu_group *qcg,\n\t\t\t\t\t   enum constraint type)\n{','static int ufs_qcom_unvote_qos_all(struct ufs_hba *hba)\n{','static inline void cancel_dwork_unvote_cpufreq(','static void ufs_qcom_cpufreq_dwork(']]
assert 'bool vote_dirty;' in hdr and 'struct mutex icc_vote_lock;' in hdr
assert 'mutex_init(&host->icc_vote_lock);' in s
assert 'if (READ_ONCE(qcg->voted) && !READ_ONCE(qcg->vote_dirty))' in s
assert 'mutex_init(&qcg->vote_lock);' in s and 'struct mutex vote_lock;' in hdr
assert 'bool freq_vote_dirty;' in hdr and 'bool freq_vote_target;' in hdr
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
typedef uint32_t u32;
typedef int32_t s32;
#define S32_MAX INT32_MAX
enum constraint {QOS_PERF,QOS_MAX};
struct device{int dummy;};
struct icc_path {u32 avg,peak;int calls,fail_at,err;};
struct freq_qos_request {bool active;int cpu;};
struct dev_pm_qos_request {unsigned int vote;int calls,err;};
struct work_struct {int dummy;};
struct delayed_work {struct work_struct work;};
struct ufs_qcom_host;
struct ufs_hba {struct device *dev;struct ufs_qcom_host *host;};
struct qos_cpu_group {struct ufs_qcom_host *host;struct dev_pm_qos_request *qos_req;unsigned int *votes,curr_vote;int mask;bool voted,vote_dirty;int vwork,vote_lock;};
struct ufs_qcom_qos_req {struct qos_cpu_group *qcg;int num_groups;void *workq;};
struct cpu_freq_info {unsigned int first_cpu,min_cpu_scale_freq,max_cpu_scale_freq;};
struct ufs_qcom_host {struct ufs_hba *hba;struct icc_path *icc_ddr,*icc_cpu;int icc_vote_lock;u32 icc_mem_vote,icc_peak_vote;struct ufs_qcom_qos_req *ufs_qos;bool dbg_en,cpufreq_dis,cpufreq_qos_ready,cur_freq_vote,freq_vote_dirty,freq_vote_target;int num_reqs_threshold,num_cpus,boost_monitor_timer;unsigned int max_boost_thres,min_boost_thres;struct cpu_freq_info *cpu_info;struct delayed_work fwork;};
static int logs,flushes,cancels,queued,freqerr[3],freqcalls[3],freqval[3],cpu_lock;
static bool online[3];
static struct freq_qos_request qos_min_req[3];
#define dev_err(...) do{logs++;}while(0)
#define dev_dbg(...) ((void)0)
#define trace_ufs_qcom_update_qos_constraints(...) ((void)0)
#define trace_ufs_fwork(...) ((void)0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define IS_ENABLED(x) 0
#define for_each_cpu(cpu,mask) for((cpu)=0;(cpu)<*(mask);(cpu)++)
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
#define to_delayed_work(w) container_of(w,struct delayed_work,work)
#define msecs_to_jiffies(x) (x)
static void mutex_lock(int *m){assert(!*m);*m=1;}
static void mutex_unlock(int *m){assert(*m);*m=0;}
static int icc_set_bw(struct icc_path *p,u32 avg,u32 peak){p->calls++;if(p->calls==p->fail_at)return p->err;p->avg=avg;p->peak=peak;return 0;}
static struct ufs_qcom_host *ufshcd_get_variant(struct ufs_hba *h){return h->host;}
static int dev_pm_qos_update_request(struct dev_pm_qos_request *r,unsigned int vote){r->calls++;if(r->err)return r->err;r->vote=vote;return 1;}
static void flush_work(int *w){assert(w);flushes++;}
static void cancel_delayed_work_sync(struct delayed_work *w){assert(w);cancels++;}
static int atomic_read(int *v){return *v;}
static void atomic_set(int *v,int n){*v=n;}
static void cpus_read_lock(void){assert(!cpu_lock);cpu_lock=1;}
static void cpus_read_unlock(void){assert(cpu_lock);cpu_lock=0;}
static bool cpu_online(unsigned int cpu){assert(cpu_lock&&cpu<3);return online[cpu];}
#define per_cpu(a,c) ((a)[c])
static bool freq_qos_request_active(struct freq_qos_request *r){assert(cpu_lock);return r->active;}
static int freq_qos_update_request(struct freq_qos_request *r,s32 val){assert(cpu_lock&&r->active&&online[r->cpu]);int cpu=r->cpu;freqcalls[cpu]++;if(freqerr[cpu])return freqerr[cpu];freqval[cpu]=val;return 1;}
static bool ufs_qcom_try_cpufreq_qos_init(struct ufs_qcom_host *h){return h->cpufreq_qos_ready;}
static void ufs_qcom_set_sched_boost(struct ufs_hba *h,bool on){(void)h;(void)on;}
static void queue_delayed_work(void *q,struct delayed_work *w,int delay){(void)q;(void)w;(void)delay;queued++;}
'''
post=r'''
static struct device dev;
static struct icc_path d,c;
static struct ufs_hba h;
static struct ufs_qcom_host host;
static struct qos_cpu_group g;
static struct ufs_qcom_qos_req qos;
static struct dev_pm_qos_request req[3];
static unsigned int votes[]={100};
static struct cpu_freq_info info[3];
static void reset(void){
 d=(struct icc_path){.avg=20,.peak=20};c=(struct icc_path){.peak=10};
 h=(struct ufs_hba){.dev=&dev,.host=&host};
 g=(struct qos_cpu_group){.host=&host,.qos_req=req,.votes=votes,.curr_vote=S32_MAX,.mask=3};
 qos=(struct ufs_qcom_qos_req){.qcg=&g,.num_groups=1};
 host=(struct ufs_qcom_host){.hba=&h,.icc_ddr=&d,.icc_cpu=&c,.icc_mem_vote=20,.icc_peak_vote=20,.ufs_qos=&qos,.cpufreq_qos_ready=true,.num_cpus=3,.cpu_info=info,.max_boost_thres=20,.min_boost_thres=5};
 logs=flushes=cancels=queued=cpu_lock=0;
 for(int i=0;i<3;i++){req[i]=(struct dev_pm_qos_request){.vote=S32_MAX};info[i]=(struct cpu_freq_info){i,100,200};freqerr[i]=freqcalls[i]=0;freqval[i]=100;online[i]=true;qos_min_req[i]=(struct freq_qos_request){.active=true,.cpu=i};}
}
static int bw(u32 a,u32 b){int ret=ufs_qcom_icc_set_bw(&host,a,b);assert(!host.icc_vote_lock&&host.icc_mem_vote==d.avg&&host.icc_peak_vote==d.peak);return ret;}
int main(void){
 reset();assert(!bw(1500000,30)&&d.peak==4194304&&c.peak==30);puts("PASS ICC pair success");
 reset();d.fail_at=1;d.err=-EIO;assert(bw(50,60)==-EIO&&d.avg==20&&!c.calls);puts("PASS DDR failure stops CPU");
 reset();c.fail_at=1;c.err=-EAGAIN;assert(bw(50,60)==-EAGAIN&&d.avg==20&&d.calls==2&&c.peak==10);puts("PASS CPU failure rolls back DDR");
 reset();c.fail_at=1;c.err=-EAGAIN;d.fail_at=2;d.err=-EIO;assert(bw(50,60)==-EAGAIN&&d.avg==50&&logs==2);assert(!bw(70,80)&&d.avg==70&&c.peak==80);puts("PASS rollback error preserves original errno and next retry");
 reset();assert(!ufs_qcom_update_qos_constraints(&g,QOS_PERF)&&g.voted&&!g.vote_dirty&&g.curr_vote==100);puts("PASS group complete vote");
 reset();req[1].err=-EIO;assert(ufs_qcom_update_qos_constraints(&g,QOS_PERF)==-EIO&&g.vote_dirty&&!g.voted&&req[0].vote==100&&req[2].vote==S32_MAX);req[1].err=0;assert(!ufs_qcom_unvote_qos_all(&h)&&!g.vote_dirty&&req[0].vote==S32_MAX&&req[1].vote==S32_MAX);puts("PASS partial boost unvote despite cached default");
 reset();req[1].err=-EIO;assert(ufs_qcom_update_qos_constraints(&g,QOS_PERF)==-EIO);req[1].err=0;assert(!ufs_qcom_update_qos_constraints(&g,QOS_PERF)&&g.voted&&!g.vote_dirty&&req[2].vote==100);puts("PASS partial boost retry");
 reset();assert(!ufs_qcom_update_qos_constraints(&g,QOS_PERF));req[1].err=-EIO;assert(ufs_qcom_unvote_qos_all(&h)==-EIO&&g.vote_dirty&&g.voted&&req[0].vote==S32_MAX);req[1].err=0;assert(!ufs_qcom_update_qos_constraints(&g,QOS_PERF)&&!g.vote_dirty&&req[0].vote==100);puts("PASS partial unvote re-vote bypasses cached vote");
 reset();assert(!ufs_qcom_update_qos_constraints(&g,QOS_PERF));req[1].err=-EIO;assert(ufs_qcom_unvote_qos_all(&h)==-EIO);req[1].err=0;assert(!ufs_qcom_unvote_qos_all(&h)&&!g.vote_dirty&&!g.voted&&req[2].vote==S32_MAX);puts("PASS partial unvote retry");
 reset();host.cur_freq_vote=true;freqerr[0]=-EIO;cancel_dwork_unvote_cpufreq(&h);assert(host.cur_freq_vote&&freqcalls[2]==1);freqerr[0]=0;cancel_dwork_unvote_cpufreq(&h);assert(!host.cur_freq_vote&&freqcalls[0]==2&&freqcalls[2]==2);puts("PASS cpufreq cleanup retained after failure");
 reset();host.num_reqs_threshold=30;freqerr[1]=-EIO;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(host.cur_freq_vote&&freqval[0]==200&&freqval[2]==200);puts("PASS partial frequency boost retains cleanup obligation");
 reset();host.cur_freq_vote=true;freqval[0]=freqval[1]=freqval[2]=200;freqerr[1]=-EIO;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(host.cur_freq_vote&&freqval[1]==200&&freqval[2]==100);freqerr[1]=0;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(!host.cur_freq_vote&&freqval[1]==100);puts("PASS partial frequency unboost retries");
 reset();online[1]=false;assert(ufs_qcom_mod_min_cpufreq(1,200)==-EAGAIN&&!freqcalls[1]&&!cpu_lock);puts("PASS offline CPU deferred");
 reset();qos_min_req[1].active=false;assert(ufs_qcom_mod_min_cpufreq(1,200)==-EAGAIN&&!freqcalls[1]&&!cpu_lock);puts("PASS inactive request deferred");
 reset();assert(ufs_qcom_mod_min_cpufreq(1,200)==1&&freqval[1]==200&&!cpu_lock);puts("PASS online active request");
 reset();host.num_reqs_threshold=30;online[1]=false;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(host.freq_vote_dirty&&host.freq_vote_target&&host.cur_freq_vote&&freqval[1]==100);online[1]=true;host.num_reqs_threshold=15;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(!host.freq_vote_dirty&&host.freq_vote_target&&freqval[1]==200);puts("PASS offline boost retries in hysteresis band");
 reset();host.num_reqs_threshold=30;online[1]=false;ufs_qcom_cpufreq_dwork(&host.fwork.work);online[1]=true;host.num_reqs_threshold=30;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(!host.freq_vote_dirty&&freqval[1]==200);puts("PASS dirty boost retries under high load");
 reset();host.cur_freq_vote=true;freqval[1]=200;online[1]=false;cancel_dwork_unvote_cpufreq(&h);assert(host.freq_vote_dirty&&!host.freq_vote_target&&host.cur_freq_vote);online[1]=true;host.num_reqs_threshold=15;ufs_qcom_cpufreq_dwork(&host.fwork.work);assert(!host.freq_vote_dirty&&!host.cur_freq_vote&&freqval[1]==100);puts("PASS cleanup retries after CPU returns");
 reset();req[1].err=-EIO;assert(ufs_qcom_update_qos_constraints(&g,QOS_PERF)==-EIO&&!g.vote_lock&&g.vote_dirty);req[1].err=0;assert(!ufs_qcom_update_qos_constraints(&g,QOS_PERF)&&!g.vote_lock&&!g.vote_dirty);puts("PASS group mutex balanced on failure and success");
 reset();assert(!ufs_qcom_unvote_qos_all(&h)&&!g.vote_lock&&!req[0].calls);puts("PASS clean unvote fast path under mutex");
 puts("20 partial ICC QoS and hotplug host checks PASS; actual concurrency and suspend admission remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'t.c';exe=pathlib.Path(d)/'t'
 p.write_text(pre+'\n'.join(funcs)+'\n'+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-variable','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True,timeout=10)
