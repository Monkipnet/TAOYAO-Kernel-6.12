#!/usr/bin/env python3
"""Run exact UFS core clock function with host mocks; characterize unresolved gating."""
import pathlib, subprocess, sys, tempfile
src=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
    i=src.index(anchor)
    return src[i:src.index('\n}',i)+2]
clock=fn('static int ufshcd_setup_clocks(struct ufs_hba *hba, bool on)\n{')
ungate=fn('static void ufshcd_ungate_work(struct work_struct *work)\n{')
gate=fn('static void ufshcd_gate_work(struct work_struct *work)\n{')
hold=fn('static int ufshcd_hold_internal(struct ufs_hba *hba, bool checked)\n{')
assert 'ufshcd_setup_clocks(hba, true);' in ungate
assert 'ufshcd_hba_vreg_set_hpm(hba);' in ungate
assert 'ufshcd_setup_clocks(hba, false);' in gate
assert 'flush_work(&hba->clk_gating.ungate_work);' in hold and 'goto start;' in hold
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <errno.h>
#include <stddef.h>
typedef long ktime_t;
enum {PRE_CHANGE,POST_CHANGE,CLKS_ON=7};
struct clk {int refs;int fail;};
struct ufs_clk_info {struct clk *clk;bool enabled,keep_link_active;const char *name;};
struct list_head {struct ufs_clk_info *entries;int n;};
struct ufs_hba {void *dev;struct list_head clk_list_head;struct {bool is_initialized;int lock,state;} clk_gating;bool active;};
static int pre_err,post_err,pre_calls,post_calls,qos_calls,trace_calls,last_trace_ret;
static ktime_t ktime_get(void){return 0;}
static ktime_t ktime_sub(ktime_t a,ktime_t b){return a-b;}
static long ktime_to_us(ktime_t a){return a;}
#define list_empty(h) (!(h)->n)
#define list_for_each_entry(c,h,m) for(int _i=0;_i<(h)->n&&((c)=&(h)->entries[_i],1);_i++)
#define IS_ERR_OR_NULL(c) (!(c))
#define scoped_guard(type,lock) for(int _once=1;_once;_once=0)
#define dev_err(...) ((void)0)
#define dev_dbg(...) ((void)0)
static int ufshcd_vops_setup_clocks(struct ufs_hba *h,bool on,int status){(void)h;(void)on;if(status==PRE_CHANGE){pre_calls++;return pre_err;}post_calls++;return post_err;}
static bool ufshcd_is_link_active(struct ufs_hba *h){return h->active;}
static int clk_prepare_enable(struct clk *c){if(c->fail)return c->fail;assert(c->refs==0);c->refs++;return 0;}
static void clk_disable_unprepare(struct clk *c){assert(c->refs==1);c->refs--;}
static void ufshcd_pm_qos_update(struct ufs_hba *h,bool on){(void)h;(void)on;qos_calls++;}
static void trace_ufshcd_clk_gating(struct ufs_hba *h,int state){(void)h;assert(state==CLKS_ON);}
static void trace_ufshcd_profile_clk_gating(struct ufs_hba *h,const char *s,long t,int ret){(void)h;(void)s;(void)t;trace_calls++;last_trace_ret=ret;}
'''
post=r'''
static struct clk c[3];
static struct ufs_clk_info a[3];
static struct ufs_hba h;
static void reset(void){
 for(int i=0;i<3;i++){c[i]=(struct clk){0};a[i]=(struct ufs_clk_info){.clk=&c[i],.name="mock"};}
 h=(struct ufs_hba){.clk_list_head={a,3},.clk_gating={.is_initialized=true}};
 pre_err=post_err=pre_calls=post_calls=qos_calls=trace_calls=last_trace_ret=0;
}
static void state(int i,int expected){assert(c[i].refs==expected&&a[i].enabled==!!expected);}
int main(void){
 reset();assert(!ufshcd_setup_clocks(&h,true));for(int i=0;i<3;i++)state(i,1);assert(h.clk_gating.state==CLKS_ON&&qos_calls==1&&trace_calls==1);puts("PASS normal enable");
 assert(!ufshcd_setup_clocks(&h,false));for(int i=0;i<3;i++)state(i,0);puts("PASS normal disable");
 reset();c[1].fail=-EIO;assert(ufshcd_setup_clocks(&h,true)==-EIO);for(int i=0;i<3;i++)state(i,0);assert(!post_calls&&!qos_calls&&last_trace_ret==-EIO);puts("PASS partial enable rollback");
 c[1].fail=0;assert(!ufshcd_setup_clocks(&h,true));for(int i=0;i<3;i++)state(i,1);assert(!ufshcd_setup_clocks(&h,false));for(int i=0;i<3;i++)state(i,0);puts("PASS retry and disable without stale reference");
 reset();h.active=true;a[0].keep_link_active=true;a[0].enabled=true;c[0].refs=1;c[2].fail=-ETIMEDOUT;assert(ufshcd_setup_clocks(&h,true)==-ETIMEDOUT);state(0,1);state(1,0);state(2,0);puts("PASS preserve live-link clock");
 reset();pre_err=-EAGAIN;assert(ufshcd_setup_clocks(&h,true)==-EAGAIN);for(int i=0;i<3;i++)state(i,0);assert(!post_calls&&!qos_calls);puts("PASS PRE failure unchanged");
 reset();a[2].enabled=true;c[2].refs=1;assert(!ufshcd_setup_clocks(&h,true));assert(trace_calls==1);for(int i=0;i<3;i++)state(i,1);puts("PASS aggregate change trace");
 reset();a[1].clk=NULL;c[2].fail=-EIO;assert(ufshcd_setup_clocks(&h,true)==-EIO);for(int i=0;i<3;i++)state(i,0);puts("PASS null clock excluded");
 reset();post_err=-EIO;assert(ufshcd_setup_clocks(&h,true)==-EIO);for(int i=0;i<3;i++)state(i,1);assert(!qos_calls&&h.clk_gating.state!=CLKS_ON);puts("OBSERVED POST failure retains generic references; vendor rollback unresolved");
 puts("8 clock host checks PASS; 1 POST failure characterization; gate/ungate/hold unresolved");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
    p.write_text(pre+clock+'\n'+post)
    subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,timeout=10)
print('OBSERVED gate/ungate ignore clock errors and void hold retries; no hardware execution')
