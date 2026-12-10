#!/usr/bin/env python3
"""Exact-source hold admission tests; legacy API is intentionally unchanged."""
import pathlib, subprocess, sys, tempfile
src=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
    i=src.index(anchor)
    return src[i:src.index('\n}',i)+2]
internal=fn('static int ufshcd_hold_internal(struct ufs_hba *hba, bool checked)\n{')
checked=fn('static int ufshcd_hold_checked(struct ufs_hba *hba)\n{')
legacy=fn('void ufshcd_hold(struct ufs_hba *hba)\n{')
queue=fn('static int ufshcd_queuecommand(struct Scsi_Host *host, struct scsi_cmnd *cmd)\n{')
assert 'EXPORT_SYMBOL_GPL(ufshcd_hold);' in src
assert 'ufshcd_hold_internal(hba, false);' in legacy
branch=queue.split('if (ufshcd_hold_checked(hba)) {',1)[1].split('\n\t}',1)[0]
assert 'set_host_byte(cmd, DID_ERROR);' in branch and 'scsi_done(cmd);' in branch and 'goto out;' in branch
assert 'ufshcd_release(' not in branch
assert queue.index('if (ufshcd_hold_checked(hba))') < queue.index('lrbp = &hba->lrb[tag];') < queue.index('ufshcd_send_command(')
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stdio.h>
enum {CLKS_ON=1,REQ_CLKS_OFF,CLKS_OFF,REQ_CLKS_ON};
struct work_struct {int dummy;};
struct delayed_work {struct work_struct work;};
struct ufs_hba {
 void *dev;
 struct {bool is_initialized,is_suspended;int lock,state,active_reqs;struct delayed_work gate_work;struct work_struct ungate_work;void *clk_gating_workq;} clk_gating;
 bool allowed,hibern8,broken,h8_allowed;
};
static struct ufs_hba h;
static struct work_struct *running;
static int locked,flushes,queues,cancels,mode;
static bool cancel_ok,flush_result_mock;
#define fallthrough __attribute__((fallthrough))
#define spin_lock_irqsave(l,f) do{assert((l)==&h.clk_gating.lock&&!locked);locked=1;(f)=0;}while(0)
#define spin_unlock_irqrestore(l,f) do{assert((l)==&h.clk_gating.lock&&locked);locked=0;(void)(f);}while(0)
#define dev_err(...) ((void)0)
static bool ufshcd_is_clkgating_allowed(struct ufs_hba *x){return x->allowed;}
static bool ufshcd_can_hibern8_during_gating(struct ufs_hba *x){return x->h8_allowed;}
static bool ufshcd_is_link_hibern8(struct ufs_hba *x){return x->hibern8;}
static bool ufshcd_is_link_broken(struct ufs_hba *x){return x->broken;}
static struct work_struct *current_work(void){return running;}
static bool cancel_delayed_work(struct delayed_work *w){assert(locked&&w==&h.clk_gating.gate_work);cancels++;return cancel_ok;}
static void trace_ufshcd_clk_gating(struct ufs_hba *x,int state){assert(locked&&x==&h&&state==h.clk_gating.state);}
static bool queue_work(void *q,struct work_struct *w){(void)q;assert(locked&&w==&h.clk_gating.ungate_work);queues++;return true;}
static bool flush_work(struct work_struct *w){
 assert(!locked&&w==&h.clk_gating.ungate_work&&flushes<3);flushes++;
 if(mode==1){h.clk_gating.state=CLKS_ON;h.hibern8=false;}
 if(mode==2){h.clk_gating.state=CLKS_ON;h.hibern8=true;}
 if(mode==3){h.clk_gating.state=CLKS_ON;h.hibern8=false;h.broken=true;}
 return flush_result_mock;
}
'''
post=r'''
static void reset(int state){
 h=(struct ufs_hba){.allowed=true,.h8_allowed=true,.clk_gating={.is_initialized=true,.state=state}};
 running=NULL;locked=flushes=queues=cancels=mode=0;cancel_ok=false;flush_result_mock=true;
}
static void expect(int ret,int refs,int nflush,int nqueue){
 assert(ufshcd_hold_checked(&h)==ret);
 assert(h.clk_gating.active_reqs==refs&&flushes==nflush&&queues==nqueue&&!locked);
}
int main(void){
 reset(CLKS_ON);h.allowed=false;expect(0,0,0,0);puts("PASS gating disabled bypass");
 reset(CLKS_ON);h.clk_gating.is_initialized=false;expect(0,0,0,0);puts("PASS uninitialized bypass");
 reset(CLKS_ON);expect(0,1,1,0);puts("PASS clocks already on");
 reset(REQ_CLKS_OFF);cancel_ok=true;expect(0,1,1,0);assert(cancels==1);puts("PASS cancel pending gate");
 reset(REQ_CLKS_OFF);mode=1;expect(0,1,1,1);assert(cancels==1);puts("PASS running gate followed by ungate");
 reset(CLKS_OFF);mode=1;expect(0,1,1,1);puts("PASS successful ungate");
 reset(CLKS_OFF);expect(-EIO,0,1,1);puts("PASS failed ungate does not spin");
 reset(REQ_CLKS_ON);expect(-EIO,0,1,0);puts("PASS pending state after flush rejected");
 reset(REQ_CLKS_ON);mode=1;expect(0,1,1,0);puts("PASS pending ungate success");
 reset(CLKS_ON);h.hibern8=true;mode=1;expect(0,1,1,0);puts("PASS Hibern8 completed before admission");
 reset(CLKS_OFF);mode=2;expect(-EIO,0,1,1);puts("PASS unresolved Hibern8 rejected");
 reset(CLKS_ON);mode=3;expect(-EIO,0,1,0);puts("PASS broken link rejected");
 reset(CLKS_ON);running=&h.clk_gating.ungate_work;expect(-EDEADLK,0,0,0);puts("PASS self-ungate rejected");
 reset(CLKS_ON);running=&h.clk_gating.gate_work.work;expect(-EDEADLK,0,0,0);puts("PASS same ordered gate rejected");
 reset(999);expect(-EIO,0,0,0);puts("PASS invalid state rejected");
 reset(CLKS_OFF);h.clk_gating.active_reqs=3;expect(-EIO,3,1,1);puts("PASS other holders preserved");
 reset(CLKS_ON);ufshcd_hold(&h);assert(h.clk_gating.active_reqs==1&&!locked&&!flushes);puts("PASS legacy ready path preserved");
 reset(CLKS_ON);h.hibern8=true;h.clk_gating.is_suspended=true;flush_result_mock=false;ufshcd_hold(&h);assert(h.clk_gating.active_reqs==1&&!locked&&flushes==1);puts("PASS legacy suspended escape preserved");
 puts("18 hold host checks PASS; SCSI admission source-checked; legacy and worker error handling remain HOLD");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
    p.write_text(pre+internal+'\n'+checked+'\n'+legacy+'\n'+post)
    subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,timeout=10)
