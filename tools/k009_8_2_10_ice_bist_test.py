#!/usr/bin/env python3
"""Host test of exact ICE BIST and lifecycle functions, not real ICE/HWKM."""
import pathlib,sys,tempfile,subprocess
s=pathlib.Path(sys.argv[1]).read_text()
def fn(a):
 i=s.index(a);return s[i:s.index('\n}',i)+2]
init=fn('static void qcom_ice_hwkm_init(')
assert 'hwkm_init_complete' not in init
functions='\n'.join(fn(a) for a in ['static int qcom_ice_wait_bist_status(','int qcom_ice_enable(','int qcom_ice_resume(','int qcom_ice_suspend('])
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
typedef uint32_t u32;
struct device {int dummy;};
struct qcom_ice {struct device *dev; char *base;bool use_hwkm,hwkm_init_complete,handle_clks;int hwkm_version;void *core_clk;};
#define QCOM_ICE_REG_BIST_STATUS 0
#define QCOM_ICE_BIST_STATUS_MASK 1
#define QCOM_ICE_HWKM_BIST_DONE_V1_VAL 17
#define QCOM_ICE_HWKM_BIST_DONE_V2_VAL 22
#define QCOM_ICE_REG_HWKM_TZ_KM_STATUS 4
#define HWKM_OFFSET(n) (n)
#define dev_err(dev,...) ((void)(dev))
static int pollerr,clkerr,clock_refs,clock_en,clock_dis,reads,inits,low,optim,standard;
static u32 bistval;
static char sequence[32];static int n;
static void mark(char c){assert(n<30);sequence[n++]=c;sequence[n]=0;}
#define readl_poll_timeout(addr,val,cond,delay,timeout) ((void)(addr),(val)=0,(void)(cond),mark('B'),pollerr)
static u32 qcom_ice_readl(struct qcom_ice *i,unsigned r){assert(i->use_hwkm&&r==4);reads++;mark('R');return bistval;}
static int clk_prepare_enable(void *c){assert(c);clock_en++;mark('E');if(!clkerr)clock_refs++;return clkerr;}
static void clk_disable_unprepare(void *c){assert(c&&clock_refs>0);clock_refs--;clock_dis++;mark('D');}
static void qcom_ice_low_power_mode_enable(struct qcom_ice *i){assert(!i->hwkm_init_complete);low++;}
static void qcom_ice_optimization_enable(struct qcom_ice *i){assert(!i->hwkm_init_complete);optim++;}
static void qcom_ice_enable_standard_mode(struct qcom_ice *i){assert(!i->hwkm_init_complete);standard++;}
static void qcom_ice_hwkm_init(struct qcom_ice *i){assert(!i->hwkm_init_complete);if(i->use_hwkm){inits++;mark('I');}}
'''
post=r'''
#include <string.h>
static struct qcom_ice ice;
static struct device dev;
static char regs[8];
static void reset(void){
 ice=(struct qcom_ice){.dev=&dev,.base=regs,.use_hwkm=true,.hwkm_init_complete=true,.handle_clks=true,.hwkm_version=1,.core_clk=(void*)1};
 pollerr=clkerr=clock_refs=clock_en=clock_dis=reads=inits=low=optim=standard=n=0;sequence[0]=0;bistval=17;
}
int main(void){
 reset();assert(!qcom_ice_enable(&ice)&&ice.hwkm_init_complete&&ice.use_hwkm&&!strcmp(sequence,"BRI"));puts("PASS enable v1");
 reset();ice.hwkm_version=2;bistval=22;assert(!qcom_ice_enable(&ice)&&ice.hwkm_init_complete&&reads==1);puts("PASS enable v2");
 reset();pollerr=-ETIMEDOUT;assert(qcom_ice_enable(&ice)==-ETIMEDOUT&&ice.use_hwkm&&!ice.hwkm_init_complete&&!reads&&!inits);puts("PASS ICE BIST timeout");
 reset();bistval=0;assert(qcom_ice_enable(&ice)==-EIO&&ice.use_hwkm&&!ice.hwkm_init_complete&&!inits);puts("PASS HWKM BIST mismatch retains mode");
 reset();assert(!qcom_ice_resume(&ice)&&ice.hwkm_init_complete&&clock_refs==1&&!strcmp(sequence,"EIBR"));assert(!qcom_ice_suspend(&ice)&&!ice.hwkm_init_complete&&!clock_refs);puts("PASS resume/suspend balance and existing register order");
 reset();clkerr=-EAGAIN;assert(qcom_ice_resume(&ice)==-EAGAIN&&!ice.hwkm_init_complete&&!clock_refs&&!clock_dis&&!inits&&!reads);puts("PASS clock acquisition failure");
 reset();pollerr=-ETIMEDOUT;assert(qcom_ice_resume(&ice)==-ETIMEDOUT&&!ice.hwkm_init_complete&&ice.use_hwkm&&!clock_refs&&clock_dis==1&&!reads);puts("PASS resume timeout rollback");
 reset();bistval=0;assert(qcom_ice_resume(&ice)==-EIO&&!ice.hwkm_init_complete&&ice.use_hwkm&&!clock_refs&&clock_dis==1);puts("PASS resume HWKM mismatch rollback");
 reset();ice.handle_clks=false;bistval=0;assert(qcom_ice_resume(&ice)==-EIO&&!clock_en&&!clock_dis&&!ice.hwkm_init_complete);puts("PASS externally managed clocks not touched");
 reset();ice.use_hwkm=false;assert(!qcom_ice_enable(&ice)&&!ice.hwkm_init_complete&&!reads&&!inits);puts("PASS legacy enable");
 reset();ice.use_hwkm=false;assert(!qcom_ice_resume(&ice)&&!ice.hwkm_init_complete&&!reads&&!inits&&clock_refs==1);puts("PASS legacy resume");
 reset();bistval=0;assert(qcom_ice_resume(&ice)==-EIO&&!clock_refs);bistval=17;assert(!qcom_ice_resume(&ice)&&ice.hwkm_init_complete&&clock_refs==1&&clock_en==2&&clock_dis==1);puts("PASS failed resume then retry");
 puts("12 ICE BIST host checks PASS; no hardware or kernel compilation");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';p.write_text(pre+functions+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
