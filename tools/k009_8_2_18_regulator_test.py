#!/usr/bin/env python3
"""Exact regulator helpers and Qualcomm resume with mocked resources."""
import pathlib,subprocess,tempfile,sys
s=pathlib.Path(sys.argv[1]).read_text()
def fn(a):
 i=s.index(a);return s[i:s.index('\n}',i)+2]
functions='\n'.join(fn(a) for a in ['static int ufs_qcom_config_vreg(','static int ufs_qcom_enable_vreg(','static int ufs_qcom_disable_vreg(','static int ufs_qcom_resume('])
pre=r'''
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#define WARN_ON(x) ((void)(x))
#define UFS_PM_LVL_3 3
#define UFS_PM_LVL_5 5
enum ufs_pm_op {UFS_RUNTIME_PM,UFS_SYSTEM_PM};
struct regulator {int refs,loads,load,load_err,enable_err,disable_err,enables,disables;};
struct ufs_vreg {bool enabled;struct regulator *reg;int max_uA;};
struct device {int unused;};
struct ufs_qcom_host;
struct ufs_hba {struct device *dev;int rpm_lvl,spm_lvl,uic_link_state,curr_dev_pwr_mode;struct ufs_qcom_host *host;};
struct ufs_qcom_host {struct ufs_vreg *vddp_ref_clk,*parent_vreg;struct ufs_hba *hba;bool dbg_en;};
static int ice_calls,lane_calls,genpd_calls,freq_calls,ice_err,lane_err,freq_err;
static int regulator_count_voltages(struct regulator *r){assert(r);return 1;}
static int regulator_set_load(struct regulator *r,int load){r->loads++;if(r->load_err)return r->load_err;r->load=load;return 0;}
static int regulator_enable(struct regulator *r){r->enables++;if(r->enable_err)return r->enable_err;assert(!r->refs);r->refs++;return 0;}
static int regulator_disable(struct regulator *r){r->disables++;if(r->disable_err)return r->disable_err;assert(r->refs==1);r->refs--;return 0;}
static struct ufs_qcom_host *ufshcd_get_variant(struct ufs_hba *h){return h->host;}
static int ufs_qcom_ice_resume(struct ufs_qcom_host *h){assert(h);ice_calls++;return ice_err;}
static int ufs_qcom_enable_lane_clks(struct ufs_qcom_host *h){assert(h);lane_calls++;return lane_err;}
static void ufs_qcom_genpd_setup(struct ufs_hba *h,bool a,bool b){assert(h&&!a&&!b);genpd_calls++;}
static int ufs_qcom_set_clk_freq(struct ufs_hba *h,bool on){assert(h&&!on);freq_calls++;return freq_err;}
#define ufs_qcom_log_str(...) ((void)0)
#define trace_ufs_qcom_resume(...) ((void)0)
'''
# config helper's dev argument is unused in donor source.
post=r'''
static struct regulator r,p;
static struct ufs_vreg vr,vp;
static struct device dev;
static struct ufs_hba h;
static struct ufs_qcom_host host;
static void reset(void){
 r=(struct regulator){0};p=(struct regulator){0};
 vr=(struct ufs_vreg){.reg=&r,.max_uA=10};
 vp=(struct ufs_vreg){.reg=&p,.max_uA=20};
 h=(struct ufs_hba){.dev=&dev,.rpm_lvl=4,.host=&host};
 host=(struct ufs_qcom_host){.vddp_ref_clk=&vr,.parent_vreg=&vp,.hba=&h};
 ice_calls=lane_calls=genpd_calls=freq_calls=ice_err=lane_err=freq_err=0;
}
int main(void){
 reset();assert(!ufs_qcom_enable_vreg(&dev,&vr)&&vr.enabled&&r.refs==1);assert(!ufs_qcom_disable_vreg(&dev,&vr)&&!vr.enabled&&!r.refs&&!r.load);puts("PASS enable and disable");
 reset();assert(!ufs_qcom_enable_vreg(&dev,&vr));r.disable_err=-EIO;assert(ufs_qcom_disable_vreg(&dev,&vr)==-EIO&&vr.enabled&&r.refs==1&&r.load==10);puts("PASS failed disable retains reference");
 reset();assert(!ufs_qcom_enable_vreg(&dev,&vr));r.load_err=-EIO;assert(ufs_qcom_disable_vreg(&dev,&vr)==-EIO&&!vr.enabled&&!r.refs&&r.load==10);assert(!ufs_qcom_disable_vreg(&dev,&vr)&&r.disables==1);puts("PASS load error after disable avoids second release");
 r.load_err=0;assert(!ufs_qcom_enable_vreg(&dev,&vr)&&r.refs==1&&vr.enabled&&r.enables==2);puts("PASS reenable after load error");
 reset();r.load_err=-ENOMEM;assert(ufs_qcom_resume(&h,UFS_RUNTIME_PM)==-ENOMEM&&!r.enables&&!p.enables&&!ice_calls&&!lane_calls);puts("PASS ref load error stops resume");
 reset();r.enable_err=-EIO;assert(ufs_qcom_resume(&h,UFS_RUNTIME_PM)==-EIO&&!vr.enabled&&!r.refs&&!p.enables&&!ice_calls);puts("PASS ref enable error stops resume");
 reset();p.enable_err=-EAGAIN;assert(ufs_qcom_resume(&h,UFS_RUNTIME_PM)==-EAGAIN&&vr.enabled&&r.refs==1&&!vp.enabled&&!p.refs&&!ice_calls);p.enable_err=0;assert(!ufs_qcom_resume(&h,UFS_RUNTIME_PM)&&r.enables==1&&p.enables==2&&ice_calls==1&&lane_calls==1);puts("PASS parent failure and retry without duplicate ref");
 reset();h.rpm_lvl=3;assert(!ufs_qcom_resume(&h,UFS_RUNTIME_PM)&&!r.enables&&p.enables==1&&ice_calls==1);puts("PASS low PM level skips ref");
 reset();host.vddp_ref_clk=NULL;host.parent_vreg=NULL;assert(!ufs_qcom_resume(&h,UFS_RUNTIME_PM)&&!r.enables&&!p.enables&&ice_calls==1);puts("PASS optional supplies absent");
 reset();ice_err=-EIO;assert(ufs_qcom_resume(&h,UFS_RUNTIME_PM)==-EIO&&vr.enabled&&vp.enabled&&!lane_calls&&!genpd_calls);puts("PASS existing ICE error propagation");
 reset();lane_err=-EIO;assert(ufs_qcom_resume(&h,UFS_RUNTIME_PM)==-EIO&&ice_calls==1&&lane_calls==1&&!genpd_calls);puts("PASS existing lane error propagation");
 reset();h.spm_lvl=5;freq_err=-EIO;assert(ufs_qcom_resume(&h,UFS_SYSTEM_PM)==-EIO&&genpd_calls==1&&freq_calls==1);puts("PASS existing system clock error propagation");
 puts("12 regulator and resume host checks PASS; no hardware or kernel compilation");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';p.write_text(pre+functions+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-fsanitize=address,undefined','-g',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
