#!/usr/bin/env python3
"""Exercise exact HPM, ungate, resume and checked hold with injected errors."""
import pathlib, subprocess, sys, tempfile
src=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
    i=src.index(anchor+'\n{')
    return src[i:src.index('\n}',i)+2]
hpm=fn('static int ufshcd_hba_vreg_set_hpm(struct ufs_hba *hba)')
ungate=fn('static void ufshcd_ungate_work(struct work_struct *work)')
resume=fn('static int ufshcd_resume(struct ufs_hba *hba)')
hold=fn('static int ufshcd_hold_internal(struct ufs_hba *hba, bool checked)')
checked=fn('static int ufshcd_hold_checked(struct ufs_hba *hba)')
assert 'static int ufshcd_hba_vreg_set_hpm(struct ufs_hba *hba);' in src
assert 'EXPORT_SYMBOL_GPL(ufshcd_hold);' in src
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <errno.h>
typedef uint32_t u32;
enum {CLKS_ON=1,REQ_CLKS_OFF,CLKS_OFF,REQ_CLKS_ON,UFS_EVT_RESUME_ERR};
struct work_struct {int dummy;};
struct delayed_work {struct work_struct work;};
struct ufs_hba {
 void *dev;
 struct {bool is_initialized,is_suspended;int lock,state,active_reqs;struct delayed_work gate_work;struct work_struct ungate_work;void *clk_gating_workq;} clk_gating;
 bool is_powered,allowed,off,aggressive,hibern8,h8_allowed,broken;
};
static struct ufs_hba h;
static int locked,pending,flushes,queues,logerr,eventerr,errors,events;
static int hpmerr,clkerr,h8err,vregerr;
static int hpmcalls,clkcalls,irqcalls,h8calls,vregcalls,lpmcalls,linkcalls;
static struct work_struct *running;
#define fallthrough __attribute__((fallthrough))
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
#define scoped_guard(type,lock) for(int once=1;once;once=0)
#define spin_lock_irqsave(l,f) do{assert((l)==&h.clk_gating.lock&&!locked);locked=1;(f)=0;}while(0)
#define spin_unlock_irqrestore(l,f) do{assert((l)==&h.clk_gating.lock&&locked);locked=0;(void)(f);}while(0)
static void mock_log(void *d,const char *fmt,const char *fn,int e){(void)d;(void)fmt;(void)fn;errors++;logerr=e;}
#define dev_err(d,f,...) mock_log(d,f,__VA_ARGS__)
static bool ufshcd_is_link_off(struct ufs_hba *x){return x->off;}
static bool ufshcd_can_aggressive_pc(struct ufs_hba *x){return x->aggressive;}
static bool ufshcd_is_clkgating_allowed(struct ufs_hba *x){return x->allowed;}
static bool ufshcd_can_hibern8_during_gating(struct ufs_hba *x){return x->h8_allowed;}
static bool ufshcd_is_link_hibern8(struct ufs_hba *x){return x->hibern8;}
static bool ufshcd_is_link_broken(struct ufs_hba *x){return x->broken;}
static int ufshcd_setup_hba_vreg(struct ufs_hba *x,bool on){assert(x==&h&&on);hpmcalls++;return hpmerr;}
static int ufshcd_setup_clocks(struct ufs_hba *x,bool on){assert(x==&h&&on&&!hpmerr);clkcalls++;if(!clkerr)x->clk_gating.state=CLKS_ON;return clkerr;}
static void ufshcd_enable_irq(struct ufs_hba *x){assert(x==&h&&!hpmerr&&!clkerr&&!vregerr);irqcalls++;}
static int ufshcd_uic_hibern8_exit(struct ufs_hba *x){assert(x==&h&&irqcalls&&x->clk_gating.is_suspended);h8calls++;return h8err;}
static void ufshcd_set_link_active(struct ufs_hba *x){assert(x==&h&&!h8err);x->hibern8=false;linkcalls++;}
static int ufshcd_vreg_set_hpm(struct ufs_hba *x){assert(x==&h&&!hpmerr);vregcalls++;return vregerr;}
static void ufshcd_vreg_set_lpm(struct ufs_hba *x){assert(x==&h);lpmcalls++;}
static void ufshcd_update_evt_hist(struct ufs_hba *x,int ev,u32 err){assert(x==&h&&ev==UFS_EVT_RESUME_ERR);eventerr=(int)err;events++;}
static void cancel_delayed_work_sync(struct delayed_work *w){assert(!locked&&w==&h.clk_gating.gate_work);}
static bool cancel_delayed_work(struct delayed_work *w){assert(locked&&w==&h.clk_gating.gate_work);return false;}
static struct work_struct *current_work(void){return running;}
static void trace_ufshcd_clk_gating(struct ufs_hba *x,int state){assert(locked&&x==&h&&state==h.clk_gating.state);}
static bool queue_work(void *q,struct work_struct *w){(void)q;assert(locked&&w==&h.clk_gating.ungate_work);pending=1;queues++;return true;}
static void ufshcd_ungate_work(struct work_struct *work);
static bool flush_work(struct work_struct *w){
 assert(!locked&&w==&h.clk_gating.ungate_work&&flushes<3);flushes++;
 if(!pending)return false;
 pending=0;running=w;ufshcd_ungate_work(w);running=NULL;return true;
}
'''
post=r'''
static void reset(void){
 h=(struct ufs_hba){.allowed=true,.aggressive=true,.h8_allowed=true,.is_powered=true,.hibern8=true,.clk_gating={.state=REQ_CLKS_ON,.is_initialized=true}};
 locked=pending=flushes=queues=logerr=eventerr=errors=events=0;
 hpmerr=clkerr=h8err=vregerr=0;
 hpmcalls=clkcalls=irqcalls=h8calls=vregcalls=lpmcalls=linkcalls=0;running=NULL;
}
static void work(void){ufshcd_ungate_work(&h.clk_gating.ungate_work);assert(!locked);}
static void failed(int err){assert(h.clk_gating.state==REQ_CLKS_ON&&errors==1&&logerr==err&&!linkcalls&&!locked);}
static void integrated(int expected){h.clk_gating.state=CLKS_OFF;assert(ufshcd_hold_checked(&h)==expected);assert(h.clk_gating.active_reqs==(expected?0:1)&&queues==1&&flushes==1&&!locked&&!pending);}
int main(void){
 reset();h.aggressive=false;assert(!ufshcd_hba_vreg_set_hpm(&h)&&!hpmcalls);puts("PASS HPM no-op");
 reset();h.aggressive=false;h.off=true;hpmerr=-EAGAIN;assert(ufshcd_hba_vreg_set_hpm(&h)==-EAGAIN&&hpmcalls==1);puts("PASS HPM exact error");
 reset();hpmerr=-EAGAIN;work();failed(-EAGAIN);assert(hpmcalls==1&&!clkcalls&&!irqcalls&&!h8calls);puts("PASS ungate HPM stops before clocks");
 reset();clkerr=-EIO;work();failed(-EIO);assert(clkcalls==1&&!irqcalls&&!h8calls);puts("PASS ungate clock failure stops before IRQ");
 reset();h8err=-ETIMEDOUT;work();failed(-ETIMEDOUT);assert(irqcalls==1&&h8calls==1&&h.hibern8&&!h.clk_gating.is_suspended);puts("PASS Hibern8 error revokes readiness");
 reset();h8err=3;h.clk_gating.is_suspended=true;work();failed(3);assert(h.clk_gating.is_suspended);puts("PASS positive Hibern8 error and suspended state");
 reset();work();assert(h.clk_gating.state==CLKS_ON&&!h.hibern8&&linkcalls==1&&!errors&&!h.clk_gating.is_suspended);puts("PASS successful Hibern8 exit");
 reset();h.clk_gating.is_suspended=true;h.hibern8=false;work();assert(h.clk_gating.state==CLKS_ON&&h.clk_gating.is_suspended&&!h8calls&&!errors);puts("PASS no Hibern8 and preserve suspension");
 reset();h.clk_gating.state=CLKS_ON;work();assert(!hpmcalls&&!clkcalls&&!irqcalls);puts("PASS already on worker path");
 reset();h.is_powered=false;assert(!ufshcd_resume(&h)&&!hpmcalls&&!events);puts("PASS unpowered resume bypass");
 reset();hpmerr=-EAGAIN;assert(ufshcd_resume(&h)==-EAGAIN&&events==1&&eventerr==-EAGAIN&&!vregcalls&&!clkcalls&&!irqcalls);puts("PASS resume HPM error");
 reset();vregerr=-EINVAL;assert(ufshcd_resume(&h)==-EINVAL&&events==1&&eventerr==-EINVAL&&!clkcalls&&!irqcalls);puts("PASS resume VREG error");
 reset();clkerr=-EIO;assert(ufshcd_resume(&h)==-EIO&&events==1&&eventerr==-EIO&&lpmcalls==1&&!irqcalls);puts("PASS resume clocks error cleanup");
 reset();assert(!ufshcd_resume(&h)&&vregcalls==1&&irqcalls==1&&!events&&!lpmcalls);puts("PASS resume success");
 reset();integrated(0);assert(linkcalls==1&&!errors);puts("PASS checked hold with real worker success");
 reset();hpmerr=-EAGAIN;integrated(-EIO);failed(-EAGAIN);puts("PASS checked hold with real HPM failure");
 reset();clkerr=-EIO;integrated(-EIO);failed(-EIO);puts("PASS checked hold with real clock failure");
 reset();h8err=-ETIMEDOUT;integrated(-EIO);failed(-ETIMEDOUT);puts("PASS checked hold with real Hibern8 failure");
 puts("18 ungate HPM resume and integrated hold host checks PASS; legacy and gate remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
    p.write_text(pre+'\n'.join([hpm,ungate,resume,hold,checked])+'\n'+post)
    subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,timeout=10)
