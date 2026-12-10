#!/usr/bin/env python3
"""Exact Qualcomm callback and PHY/QoS helper host fault injection."""
import pathlib, subprocess, sys, tempfile
s=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
 i=s.index(anchor);return s[i:s.index('\n}',i)+2]
funcs=[fn(a) for a in ['static int ufs_qcom_phy_power_on(struct ufs_hba *hba)\n{','static int ufs_qcom_phy_power_off(struct ufs_hba *hba)\n{','static int ufs_qcom_unvote_qos_all(struct ufs_hba *hba)\n{','static int ufs_qcom_enable_ref_unipro_clks(','static int ufs_qcom_setup_clocks(']]
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
typedef uint32_t u32;
enum ufs_notify_change_status {PRE_CHANGE,POST_CHANGE};
enum {MODE_MIN,QOS_MAX,UFS_QCOM_BER_MODE_MAX=3};
struct clk {int refs,err,calls;};
struct ufs_clk_info {struct clk *clk;bool enabled;};
struct phy {int refs,onerr,offerr,oncalls,offcalls;};
struct qos_cpu_group {bool voted,vote_dirty;int vwork,err,calls;};
struct ufs_qcom_qos_req {struct qos_cpu_group *qcg;int num_groups;void *workq;};
struct ufs_qcom_host;
struct ufs_hba {void *dev;struct ufs_qcom_host *host;int pwr_info;bool active,h8,off;};
struct ufs_qcom_host {
 struct ufs_hba *hba;struct phy *generic_phy;struct ufs_clk_info *ref_clki,*core_unipro_clki;
 struct ufs_qcom_qos_req *ufs_qos;int phy_mutex,clks_on,therm_mitigation,fwork,boost_monitor_timer;
 bool is_phy_pwr_on,is_lane_clks_enabled,is_dev_ref_clk_enabled,cpufreq_dis,dbg_en;
};
struct bw {u32 mem_bw,cfg_bw;};
static struct bw ufs_qcom_bw_table[1][1][1]={{{{1,2}}}};
static long idle_start,idle_time[UFS_QCOM_BER_MODE_MAX];
static int iccerr,lanerr,icc_calls,lane_calls,lane_off,src_in,src_out,cancel_calls,queued,flushes;
#define READ_ONCE(x) (x)
#define dev_err(...) ((void)0)
#define ufs_qcom_log_str(...) ((void)0)
#define trace_ufs_qcom_setup_clocks(...) ((void)0)
static struct ufs_qcom_host *ufshcd_get_variant(struct ufs_hba *h){return h->host;}
static void mutex_lock(int *m){assert(!*m);*m=1;}
static void mutex_unlock(int *m){assert(*m);*m=0;}
static int phy_power_on(struct phy *p){p->oncalls++;if(p->onerr)return p->onerr;assert(!p->refs);p->refs++;return 0;}
static int phy_power_off(struct phy *p){p->offcalls++;if(p->offerr)return p->offerr;assert(p->refs==1);p->refs--;return 0;}
static int clk_prepare_enable(struct clk *c){c->calls++;if(c->err)return c->err;assert(!c->refs);c->refs++;return 0;}
static void clk_disable_unprepare(struct clk *c){assert(c->refs==1);c->refs--;}
static void atomic_set(int *v,int n){*v=n;}
static int atomic_read(int *v){return *v;}
static long ktime_get(void){return 100;}
static long ktime_sub(long a,long b){return a-b;}
static long ktime_to_ms(long a){return a;}
static bool ufs_qcom_is_link_hibern8(struct ufs_hba *h){return h->h8;}
static bool ufs_qcom_is_link_off(struct ufs_hba *h){return h->off;}
static bool ufs_qcom_is_link_active(struct ufs_hba *h){return h->active;}
static bool ufshcd_is_hs_mode(int *v){return *v!=0;}
static int ufs_qcom_icc_update_bw(struct ufs_qcom_host *h){(void)h;icc_calls++;return iccerr;}
static int ufs_qcom_icc_set_bw(struct ufs_qcom_host *h,u32 a,u32 b){(void)h;assert(a==1&&b==2);icc_calls++;return iccerr;}
static int ufs_qcom_enable_lane_clks(struct ufs_qcom_host *h){if(h->is_lane_clks_enabled)return 0;lane_calls++;if(lanerr)return lanerr;h->is_lane_clks_enabled=true;return 0;}
static void ufs_qcom_disable_lane_clks(struct ufs_qcom_host *h){if(h->is_lane_clks_enabled){lane_off++;h->is_lane_clks_enabled=false;}}
static void ufs_qcom_phy_set_src_clk_h8_exit(struct phy *p){assert(p);src_out++;}
static void ufs_qcom_phy_set_src_clk_h8_enter(struct phy *p){assert(p);src_in++;}
static void ufs_qcom_wait_for_cq_hp_update(struct ufs_hba *h){assert(h);}
static void ufs_qcom_dev_ref_clk_ctrl(struct ufs_qcom_host *h,bool on){h->is_dev_ref_clk_enabled=on;}
static void cancel_dwork_unvote_cpufreq(struct ufs_hba *h){assert(h);cancel_calls++;}
#define msecs_to_jiffies(x) (x)
static void queue_delayed_work(void *q,int *w,int t){(void)q;(void)w;(void)t;queued++;}
static void flush_work(int *w){assert(w);flushes++;}
static int ufs_qcom_update_qos_constraints(struct qos_cpu_group *q,int type){assert(type==QOS_MAX);q->calls++;if(q->err)return q->err;q->voted=false;return 0;}
'''
post=r'''
static struct clk r,u;
static struct ufs_clk_info ref,uni;
static struct phy phy;
static struct qos_cpu_group g[3];
static struct ufs_qcom_qos_req qos;
static struct ufs_hba h;
static struct ufs_qcom_host host;
static void reset(bool on){
 r=(struct clk){.refs=on};u=(struct clk){.refs=on};ref=(struct ufs_clk_info){&r,on};uni=(struct ufs_clk_info){&u,on};
 phy=(struct phy){.refs=on};for(int i=0;i<3;i++)g[i]=(struct qos_cpu_group){.voted=on};
 qos=(struct ufs_qcom_qos_req){.qcg=g,.num_groups=3};
 h=(struct ufs_hba){.host=&host,.pwr_info=1,.h8=true};
 host=(struct ufs_qcom_host){.hba=&h,.generic_phy=&phy,.ref_clki=&ref,.core_unipro_clki=&uni,.ufs_qos=&qos,.is_phy_pwr_on=on,.is_lane_clks_enabled=on,.is_dev_ref_clk_enabled=on,.clks_on=on};
 iccerr=lanerr=icc_calls=lane_calls=lane_off=src_in=src_out=cancel_calls=queued=flushes=0;
}
static int cb(bool on,enum ufs_notify_change_status st){int ret=ufs_qcom_setup_clocks(&h,on,st);assert(!host.phy_mutex&&r.refs==ref.enabled&&u.refs==uni.enabled&&phy.refs==host.is_phy_pwr_on);return ret;}
static void down(void){assert(!cb(false,PRE_CHANGE));assert(!cb(false,POST_CHANGE));}
static void up(void){assert(!cb(true,PRE_CHANGE));assert(!cb(true,POST_CHANGE));assert(host.clks_on);}
int main(void){
 reset(false);up();assert(phy.refs==1&&r.refs==1&&u.refs==1&&lane_calls==1);down();assert(!phy.refs&&!r.refs&&!u.refs&&!host.clks_on&&lane_off==1);puts("PASS full on/off cycle");
 reset(false);h.host=NULL;assert(!ufs_qcom_setup_clocks(&h,true,PRE_CHANGE)&&!icc_calls);puts("PASS no variant");
 reset(false);host.clks_on=1;iccerr=-EAGAIN;assert(cb(true,PRE_CHANGE)==-EAGAIN&&!host.clks_on&&!lane_calls&&!r.calls&&!u.calls);puts("PASS PRE ICC failure stops acquisition");
 reset(false);lanerr=-EIO;assert(cb(true,PRE_CHANGE)==-EIO&&!host.clks_on&&!r.calls);puts("PASS lane error");
 reset(false);u.err=-ETIMEDOUT;assert(cb(true,PRE_CHANGE)==-ETIMEDOUT&&ref.enabled&&!uni.enabled&&!host.clks_on);u.err=0;up();assert(r.calls==1&&u.calls==2&&lane_calls==1);puts("PASS partial PRE acquisition retry");
 reset(true);phy.offerr=-EIO;assert(cb(false,PRE_CHANGE)==-EIO&&!host.clks_on&&!uni.enabled&&ref.enabled&&phy.refs==1);phy.offerr=0;up();assert(phy.oncalls==0&&r.calls==0&&u.calls==1);puts("PASS partial PHY off failure recovery without duplicate ref");
 reset(false);assert(!cb(true,PRE_CHANGE));phy.onerr=-EIO;assert(cb(true,POST_CHANGE)==-EIO&&!host.clks_on&&!queued&&!host.is_phy_pwr_on);phy.onerr=0;up();assert(r.calls==1&&u.calls==1&&phy.oncalls==2&&phy.refs==1);puts("PASS POST PHY on failure and retry");
 reset(true);assert(!cb(false,PRE_CHANGE));iccerr=-EIO;assert(cb(false,POST_CHANGE)==-EIO&&!host.clks_on&&cancel_calls==1&&lane_off==1&&flushes==3);puts("PASS POST ICC failure still cleans QoS");
 reset(true);assert(!cb(false,PRE_CHANGE));g[0].err=-EAGAIN;assert(cb(false,POST_CHANGE)==-EAGAIN&&!host.clks_on&&g[0].voted&&!g[1].voted&&!g[2].voted&&cancel_calls==1);puts("PASS first QoS failure survives later success");
 g[0].err=0;assert(!cb(false,POST_CHANGE)&&!g[0].voted&&g[0].calls==2&&g[1].calls==1&&lane_off==1);puts("PASS QoS retry skips completed groups");
 reset(true);assert(!cb(false,PRE_CHANGE));iccerr=-EIO;g[1].err=-EINVAL;assert(cb(false,POST_CHANGE)==-EIO&&g[1].voted&&cancel_calls==1);puts("PASS ICC first error preserved");
 reset(true);g[0].err=-ENOMEM;g[2].err=-EIO;assert(ufs_qcom_unvote_qos_all(&h)==-ENOMEM&&g[0].voted&&g[2].voted&&!g[1].voted);puts("PASS multiple QoS errors first preserved");
 reset(true);host.ufs_qos=NULL;assert(!ufs_qcom_unvote_qos_all(&h)&&!flushes);puts("PASS no QoS");
 reset(true);h.active=true;h.h8=false;assert(!cb(false,PRE_CHANGE));assert(phy.refs==1&&ref.enabled&&uni.enabled&&!host.clks_on);puts("PASS active link preserved");
 reset(false);assert(!cb(true,PRE_CHANGE)&&!host.clks_on);assert(!cb(true,POST_CHANGE)&&host.clks_on);puts("PASS readiness only on POST success");
 puts("15 Qualcomm transition host checks PASS; PHY provider rollback and concurrency remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
 p.write_text(pre+'\n'.join(funcs)+'\n'+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True,timeout=10)
