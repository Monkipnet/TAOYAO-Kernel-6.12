#!/usr/bin/env python3
"""Test exact checked UFS EH preparation and resource references. Host mocks only."""
import pathlib,sys,subprocess,tempfile
src=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
    i=src.index(anchor);return src[i:src.index('\n}',i)+2]
prepare=fn('static int ufshcd_err_handling_prepare(')
unprepare=fn('static void ufshcd_err_handling_unprepare(')
link=fn('int ufshcd_link_recovery(')
handler=fn('static void ufshcd_err_handler(')
assert handler.index('ufshcd_rpm_get_noresume(hba);') < handler.index('if (hba->pm_op_in_progress)')
assert handler.index('ufshcd_link_recovery(hba);') < handler.index('down(&hba->host_sem);')
assert 'ufshcd_rpm_put(hba);\n\t\t\treturn;' in handler
assert handler.index('ufshcd_err_handling_prepare(hba);') < handler.index('ufshcd_complete_requests(hba, false);')
assert handler.index('ufshcd_clear_eh_in_progress(hba);') < handler.index('ufshcd_err_handling_unprepare(hba);')
assert 'prepare_err = ufshcd_err_handling_prepare(hba);' in handler
failbranch=handler.split('if (prepare_err) {',1)[1].split('\n\t}',1)[0]
assert 'up(&hba->host_sem);' in failbranch and 'return;' in failbranch
assert 'ufshcd_err_handling_unprepare' not in failbranch
assert handler.index('if (prepare_err)') < handler.index('ufshcd_set_eh_in_progress(hba);')
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
enum ufs_pm_op {UFS_RUNTIME_PM,UFS_SYSTEM_PM};
enum {UFSHCD_STATE_RESET=1,UFSHCD_STATE_ERROR=2,UFSHCD_STATE_OPERATIONAL=3};
struct device {bool suspended,is_wlun;};
struct wlun {struct device sdev_gendev;};
struct host {int tag_set,host_lock;};
struct ufs_hba {
 struct device *dev;struct wlun *ufs_device_wlun;struct host *host;
 bool is_sys_suspended;struct {void *vccq,*vccq2;} vreg_info;
 struct {bool is_enabled;} clk_scaling;
 int eeh_work,ufshcd_state;
};
static int fail_at,n,refs,wlrefs,holds,blocked,locked,eh,reseterr,pmop;
static bool gating,scaling;
static int positive_at,fail_code;
static char seq[64];
static int mark(char c){assert(n<62);seq[n++]=c;seq[n]=0;return n==fail_at?fail_code:n==positive_at?1:0;}
static int pm_runtime_get_sync(struct device *d){assert(d);refs++;return mark('P');}
static int ufshcd_rpm_get_sync(struct ufs_hba *h){assert(h);wlrefs++;return mark('W');}
static int pm_runtime_status_suspended(struct device *d){return d->suspended;}
static int ufshcd_setup_hba_vreg(struct ufs_hba *h,bool on){assert(h&&on);return mark('V');}
static void ufshcd_enable_irq(struct ufs_hba *h){assert(h);mark('I');}
static int ufshcd_setup_vreg(struct ufs_hba *h,bool on){assert(h&&on);return mark('R');}
static int ufshcd_config_vreg_hpm(struct ufs_hba *h,void *v){assert(h&&v);return mark('L');}
static void ufshcd_hold(struct ufs_hba *h){assert(h);holds++;mark('H');}
static bool ufshcd_is_clkgating_allowed(struct ufs_hba *h){assert(h);return gating;}
static int ufshcd_setup_clocks(struct ufs_hba *h,bool on){assert(h&&on);return mark('C');}
static int ufshcd_vops_resume(struct ufs_hba *h,enum ufs_pm_op op){assert(h);pmop=op;return mark('M');}
static bool ufshcd_is_clkscaling_supported(struct ufs_hba *h){assert(h);return scaling;}
static void ufshcd_suspend_clkscaling(struct ufs_hba *h){assert(h);mark('S');}
static void ufshcd_clk_scaling_allow(struct ufs_hba *h,bool on){assert(h&&!on);mark('A');}
static void ufshcd_scsi_block_requests(struct ufs_hba *h){assert(h);blocked++;mark('B');}
static void blk_mq_wait_quiesce_done(int *p){assert(p&&blocked);mark('Q');}
static void cancel_work_sync(int *p){assert(p&&blocked);mark('X');}
static void ufshcd_scsi_unblock_requests(struct ufs_hba *h){assert(h&&blocked==1);blocked--;mark('U');}
static void ufshcd_release(struct ufs_hba *h){assert(h&&holds==1);holds--;mark('h');}
static void ufshcd_clk_scaling_suspend(struct ufs_hba *h,bool on){assert(h&&!on);mark('s');}
static void ufshcd_rpm_put(struct ufs_hba *h){assert(h&&wlrefs==1);wlrefs--;mark('w');}
static void pm_runtime_put(struct device *d){assert(d&&refs==1);refs--;mark('p');}
static void pm_runtime_put_noidle(struct device *d){assert(d);if(d->is_wlun){assert(wlrefs==1);wlrefs--;mark('w');}else{assert(refs==1);refs--;mark('p');}}
#define spin_lock_irqsave(l,f) do{assert((l)&&!locked);locked=1;(f)=0;}while(0)
#define spin_unlock_irqrestore(l,f) do{assert((l)&&locked);locked=0;(void)(f);}while(0)
static void ufshcd_set_eh_in_progress(struct ufs_hba *h){assert(locked&&h->ufshcd_state==1);eh=1;}
static void ufshcd_clear_eh_in_progress(struct ufs_hba *h){assert(h&&locked&&eh);eh=0;}
static void ufshcd_device_reset(struct ufs_hba *h){assert(!locked&&eh&&h->ufshcd_state==1);mark('D');}
static int ufshcd_host_reset_and_restore(struct ufs_hba *h){assert(!locked&&eh);mark('T');if(!reseterr)h->ufshcd_state=3;return reseterr;}
#define dev_err(...) ((void)0)
'''
post=r'''
static struct device dev;
static struct wlun wl;
static struct host host={.host_lock=1};
static struct ufs_hba h;
static void reset(void){
 h=(struct ufs_hba){.dev=&dev,.ufs_device_wlun=&wl,.host=&host,.vreg_info={(void*)1,(void*)1},.clk_scaling={true}};
 wl.sdev_gendev.suspended=false;wl.sdev_gendev.is_wlun=true;positive_at=0;fail_code=-EIO;fail_at=n=refs=wlrefs=holds=blocked=locked=eh=reseterr=pmop=0;gating=false;scaling=true;seq[0]=0;
}
static void balanced(void){assert(!refs&&!wlrefs&&!holds&&!blocked&&!locked);}
static void prepared(void){assert(refs==1&&wlrefs==1&&holds==1&&blocked==1);}
int main(void){
 reset();assert(!ufshcd_err_handling_prepare(&h));prepared();assert(!strcmp(seq,"PWHSABQX"));ufshcd_err_handling_unprepare(&h);balanced();puts("PASS active path reference and queue balance");
 reset();wl.sdev_gendev.suspended=true;assert(!ufshcd_err_handling_prepare(&h));prepared();assert(!strcmp(seq,"PWVIRLLHCMBQX")&&pmop==UFS_RUNTIME_PM);ufshcd_err_handling_unprepare(&h);balanced();puts("PASS suspended path reference and queue balance");
 reset();h.is_sys_suspended=true;gating=true;assert(!ufshcd_err_handling_prepare(&h));prepared();assert(!strcmp(seq,"PWVIRLLHMBQX")&&pmop==UFS_SYSTEM_PM);ufshcd_err_handling_unprepare(&h);balanced();puts("PASS system suspend with clock gating");
 reset();scaling=false;assert(!ufshcd_err_handling_prepare(&h));ufshcd_err_handling_unprepare(&h);balanced();assert(!strcmp(seq,"PWHABQXU hwp")==0);puts("PASS clock scaling unsupported");
 /* PM get_sync failure is recoverable only via the explicit suspended branch. */
 for(int f=1;f<=2;f++){
  reset();wl.sdev_gendev.suspended=true;fail_at=f;
  assert(!ufshcd_err_handling_prepare(&h));prepared();
  assert(!strcmp(seq,"PWVIRLLHCMBQX"));ufshcd_err_handling_unprepare(&h);balanced();
  printf("PASS suspended PM fallback %d\n",f);
  reset();fail_at=f;fail_code=-EAGAIN;
  assert(ufshcd_err_handling_prepare(&h)==-EAGAIN);balanced();
  assert(h.ufshcd_state==UFSHCD_STATE_ERROR&&!strcmp(seq,"PWwp"));
  printf("PASS active PM failure %d\n",f);
  reset();positive_at=f;assert(!ufshcd_err_handling_prepare(&h));prepared();
  ufshcd_err_handling_unprepare(&h);balanced();puts("PASS positive PM return");
 }
 const int fails[]={3,5,6,7,9,10};
 const char *expected[]={"PWVwp","PWVIRwp","PWVIRLwp","PWVIRLLwp","PWVIRLLHChwp","PWVIRLLHCMhwp"};
 for(unsigned i=0;i<sizeof(fails)/sizeof(fails[0]);i++){
  reset();wl.sdev_gendev.suspended=true;fail_at=fails[i];fail_code=-ETIMEDOUT;
  assert(ufshcd_err_handling_prepare(&h)==-ETIMEDOUT);balanced();
  assert(h.ufshcd_state==UFSHCD_STATE_ERROR&&!strcmp(seq,expected[i]));
  printf("PASS stopped after fallback failure %d\n",fails[i]);
 }
 reset();h.is_sys_suspended=true;gating=true;fail_at=9;
 assert(ufshcd_err_handling_prepare(&h)==-EIO);balanced();
 assert(h.ufshcd_state==UFSHCD_STATE_ERROR&&!strcmp(seq,"PWVIRLLHMhwp"));
 puts("PASS gated system resume failure");
 reset();assert(!ufshcd_link_recovery(&h)&&h.ufshcd_state==3&&!eh&&!locked&&!refs&&!wlrefs&&!strcmp(seq,"DT"));puts("PASS direct link recovery without PM acquisition");
 reset();reseterr=-EIO;assert(ufshcd_link_recovery(&h)==-EIO&&h.ufshcd_state==2&&!eh&&!locked&&!strcmp(seq,"DT"));puts("PASS direct link recovery failure enters ERROR");
 puts("19 EH host checks PASS; explicit suspended recovery preserved; NOT a hardware safety pass");return 0;
}
'''
# Check exact expected non-scaling sequence.
post=post.replace('assert(!strcmp(seq,"PWHABQXU hwp")==0);','assert(!strcmp(seq,"PWHABQXUhwp"));')
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test'
 p.write_text(pre+prepare+'\n'+unprepare+'\n'+link+'\n'+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g','-no-pie',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
