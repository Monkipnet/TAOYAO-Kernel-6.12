#!/usr/bin/env python3
"""Exact-source Gate/Ungate/release fault injection; ordered queue modeled, not kernel scheduling."""
import pathlib, subprocess, sys, tempfile
src=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
    i=src.index(anchor+'\n{')
    return src[i:src.index('\n}',i)+2]
functions=[fn(a) for a in [
 'static int ufshcd_hba_vreg_set_hpm(struct ufs_hba *hba)',
 'static int ufshcd_hba_vreg_set_lpm(struct ufs_hba *hba)',
 'static void ufshcd_ungate_work(struct work_struct *work)',
 'static void ufshcd_gate_work(struct work_struct *work)',
 'static void __ufshcd_release(struct ufs_hba *hba)',
 'static int ufshcd_hold_internal(struct ufs_hba *hba, bool checked)',
 'static int ufshcd_hold_checked(struct ufs_hba *hba)']]
assert 'EXPORT_SYMBOL_GPL(ufshcd_hold);' in src
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <errno.h>
enum {CLKS_ON=1,REQ_CLKS_OFF,CLKS_OFF,REQ_CLKS_ON,UFSHCD_STATE_OPERATIONAL};
struct work_struct {int dummy;};
struct delayed_work {struct work_struct work;};
struct host {int *host_lock;};
struct ufs_hba {
 void *dev; struct host *host; int ufshcd_state;
 struct {bool is_initialized,is_suspended;int lock,state,active_reqs,delay_ms;struct delayed_work gate_work;struct work_struct ungate_work;void *clk_gating_workq;} clk_gating;
 bool allowed,off,aggressive,hibern8,h8_allowed,broken,busy,tasks;
};
static struct ufs_hba h;
static int host_lock, pending, delayed, queued, gate_queued, flushes, errors, logerr;
static int disable_err,enable_err,lpmerr,hpmerr,enter_err,exit_err;
static int irq_on,irq_enable,irq_disable,clk_on,clk_off,hpmcalls,lpmcalls,enters,exits;
static bool race_arrival;
static struct host host={.host_lock=&host_lock};
static struct work_struct *running;
#define fallthrough __attribute__((fallthrough))
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
static void lock(int *l){assert(l&&!*l);*l=1;}
static void unlock(int *l){assert(l&&*l);*l=0;}
struct scope {int *l;};
static struct scope acquire(int *l){lock(l);return (struct scope){l};}
static void release_scope(struct scope *s){if(s->l){unlock(s->l);s->l=NULL;}}
#define scoped_guard(type,lockptr) for(struct scope s __attribute__((cleanup(release_scope)))=acquire(lockptr);s.l;release_scope(&s))
#define spin_lock_irqsave(l,f) do{lock(l);(f)=0;}while(0)
#define spin_unlock_irqrestore(l,f) do{unlock(l);(void)(f);}while(0)
#define lockdep_assert_held(l) assert(*(l))
#define msecs_to_jiffies(x) (x)
static void mock_log(void *d,const char *fmt,const char *fn,int e){(void)d;(void)fmt;(void)fn;errors++;logerr=e;}
#define dev_err(d,f,...) mock_log(d,f,__VA_ARGS__)
static bool ufshcd_is_link_off(struct ufs_hba *x){return x->off;}
static bool ufshcd_can_aggressive_pc(struct ufs_hba *x){return x->aggressive;}
static bool ufshcd_is_clkgating_allowed(struct ufs_hba *x){return x->allowed;}
static bool ufshcd_can_hibern8_during_gating(struct ufs_hba *x){return x->h8_allowed;}
static bool ufshcd_is_link_hibern8(struct ufs_hba *x){return x->hibern8;}
static bool ufshcd_is_link_broken(struct ufs_hba *x){return x->broken;}
static bool ufshcd_is_ufs_dev_busy(struct ufs_hba *x){assert(host_lock);return x->busy;}
static bool ufshcd_has_pending_tasks(struct ufs_hba *x){assert(host_lock);return x->tasks;}
static int ufshcd_setup_hba_vreg(struct ufs_hba *x,bool on){
 assert(x==&h&&!h.clk_gating.lock);
 if(on){hpmcalls++;return hpmerr;}
 lpmcalls++;return lpmerr;
}
static int ufshcd_setup_clocks(struct ufs_hba *x,bool on){
 assert(x==&h&&!h.clk_gating.lock);
 if(on){clk_on++;if(!enable_err)x->clk_gating.state=CLKS_ON;return enable_err;}
 assert(!irq_on);clk_off++;
 if(race_arrival){x->clk_gating.state=REQ_CLKS_ON;pending=1;queued++;}
 return disable_err;
}
static void ufshcd_enable_irq(struct ufs_hba *x){assert(x==&h&&!enable_err&&!hpmerr);irq_on=1;irq_enable++;}
static void ufshcd_disable_irq(struct ufs_hba *x){assert(x==&h&&irq_on);irq_on=0;irq_disable++;}
static int ufshcd_uic_hibern8_enter(struct ufs_hba *x){assert(x==&h&&irq_on);enters++;return enter_err;}
static int ufshcd_uic_hibern8_exit(struct ufs_hba *x){assert(x==&h&&irq_on&&x->clk_gating.is_suspended);exits++;return exit_err;}
static void ufshcd_set_link_active(struct ufs_hba *x){assert(x==&h&&!exit_err);x->hibern8=false;}
static void ufshcd_set_link_hibern8(struct ufs_hba *x){assert(x==&h&&!enter_err);x->hibern8=true;}
static void cancel_delayed_work_sync(struct delayed_work *w){assert(w==&h.clk_gating.gate_work&&!h.clk_gating.lock);delayed=0;}
static bool cancel_delayed_work(struct delayed_work *w){assert(h.clk_gating.lock&&w==&h.clk_gating.gate_work);bool was=delayed;delayed=0;return was;}
static struct work_struct *current_work(void){return running;}
static void trace_ufshcd_clk_gating(struct ufs_hba *x,int state){assert(x==&h&&state==h.clk_gating.state);}
static bool queue_work(void *q,struct work_struct *w){
 (void)q;assert(h.clk_gating.lock&&w==&h.clk_gating.ungate_work);
 if(pending)return false;pending=1;queued++;return true;
}
static bool queue_delayed_work(void *q,struct delayed_work *w,int delay){
 (void)q;(void)delay;assert(h.clk_gating.lock&&w==&h.clk_gating.gate_work);
 if(delayed)return false;delayed=1;gate_queued++;return true;
}
static void ufshcd_ungate_work(struct work_struct *work);
static bool flush_work(struct work_struct *w){
 assert(!h.clk_gating.lock&&!host_lock&&w==&h.clk_gating.ungate_work&&flushes<3);
 flushes++;
 if(!pending)return false;
 pending=0;running=w;ufshcd_ungate_work(w);running=NULL;return true;
}
'''
post=r'''
static void reset(void){
 h=(struct ufs_hba){.host=&host,.ufshcd_state=UFSHCD_STATE_OPERATIONAL,.allowed=true,.aggressive=true,.h8_allowed=true,.clk_gating={.state=REQ_CLKS_OFF,.is_initialized=true}};
 host_lock=pending=delayed=queued=gate_queued=flushes=errors=logerr=0;
 disable_err=enable_err=lpmerr=hpmerr=enter_err=exit_err=0;
 irq_on=1;irq_enable=irq_disable=clk_on=clk_off=hpmcalls=lpmcalls=enters=exits=0;
 running=NULL;race_arrival=false;
}
static void gate(void){running=&h.clk_gating.gate_work.work;ufshcd_gate_work(running);running=NULL;assert(!h.clk_gating.lock&&!host_lock);}
static void drop(void){lock(&h.clk_gating.lock);__ufshcd_release(&h);unlock(&h.clk_gating.lock);assert(!host_lock);}
static void recovery(int error){assert(errors==1&&logerr==error&&h.clk_gating.state==REQ_CLKS_ON&&pending&&queued==1&&!irq_on);}
static void restore_hold(int result){assert(ufshcd_hold_checked(&h)==result);assert(!pending&&flushes==1&&h.clk_gating.active_reqs==(result?0:1));}
int main(void){
 reset();gate();assert(h.clk_gating.state==CLKS_OFF&&!irq_on&&lpmcalls==1&&h.hibern8&&!pending);puts("PASS ordinary gate");
 reset();h.aggressive=false;assert(!ufshcd_hba_vreg_set_lpm(&h)&&!lpmcalls);puts("PASS LPM no-op");
 reset();h.aggressive=false;h.off=true;lpmerr=-EAGAIN;assert(ufshcd_hba_vreg_set_lpm(&h)==-EAGAIN&&lpmcalls==1);puts("PASS exact LPM error");
 reset();disable_err=-EIO;gate();recovery(-EIO);assert(!lpmcalls);restore_hold(0);assert(irq_on&&h.clk_gating.state==CLKS_ON&&!h.hibern8);puts("PASS failed clock disable restored by ordered ungate");
 reset();lpmerr=-EAGAIN;gate();recovery(-EAGAIN);assert(lpmcalls==1);restore_hold(0);assert(irq_on&&!h.hibern8);puts("PASS failed LPM restored");
 reset();disable_err=-EIO;race_arrival=true;gate();recovery(-EIO);restore_hold(0);assert(queued==1);puts("PASS existing ungate coalesced");
 reset();race_arrival=true;gate();assert(h.clk_gating.state==REQ_CLKS_ON&&pending&&!irq_on);restore_hold(0);assert(irq_on&&!h.hibern8);puts("PASS normal gate concurrent arrival");
 reset();disable_err=-EIO;enable_err=-ETIMEDOUT;gate();recovery(-EIO);restore_hold(-EIO);assert(!irq_on&&h.clk_gating.state==REQ_CLKS_ON&&errors==2&&logerr==-ETIMEDOUT);puts("PASS failed recovery rejects checked I/O");
 reset();lpmerr=-EAGAIN;hpmerr=-EINVAL;gate();recovery(-EAGAIN);restore_hold(-EIO);assert(!irq_on&&!clk_on&&errors==2);puts("PASS recovery HPM fails closed");
 reset();disable_err=-EIO;exit_err=-ETIMEDOUT;gate();recovery(-EIO);restore_hold(-EIO);assert(irq_on&&h.clk_gating.state==REQ_CLKS_ON&&h.hibern8);puts("PASS recovery Hibern8 failure rejects I/O");
 reset();enter_err=-EIO;gate();assert(h.clk_gating.state==CLKS_ON&&irq_on&&!clk_off&&!lpmcalls&&!pending&&errors==1);puts("PASS Hibern8 enter failure stops gate");
 reset();h.clk_gating.state=CLKS_OFF;gate();assert(h.clk_gating.state==CLKS_OFF&&!clk_off&&!enters);puts("PASS stale gate does not publish ready");
 reset();h.clk_gating.state=REQ_CLKS_ON;gate();assert(h.clk_gating.state==CLKS_ON&&!clk_off);puts("PASS canceled gate path");
 reset();h.clk_gating.is_suspended=true;gate();assert(h.clk_gating.state==CLKS_ON&&!clk_off);puts("PASS suspended gate skipped");
 reset();h.clk_gating.active_reqs=1;gate();assert(!clk_off&&!enters);puts("PASS held request blocks gating");
 reset();h.busy=true;gate();assert(!clk_off&&!enters);puts("PASS busy host blocks gating");
 reset();h.clk_gating.state=REQ_CLKS_ON;h.clk_gating.active_reqs=1;drop();assert(!h.clk_gating.active_reqs&&!delayed&&h.clk_gating.state==REQ_CLKS_ON);puts("PASS last release cannot gate failed state");
 reset();h.clk_gating.state=CLKS_ON;h.clk_gating.active_reqs=1;drop();assert(!h.clk_gating.active_reqs&&delayed&&gate_queued==1&&h.clk_gating.state==REQ_CLKS_OFF);puts("PASS ordinary last release schedules gate");
 puts("18 gate recovery and release host checks PASS; vendor rollback and legacy hold remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
    p.write_text(pre+'\n'.join(functions)+'\n'+post)
    subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-misleading-indentation','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,timeout=10)
