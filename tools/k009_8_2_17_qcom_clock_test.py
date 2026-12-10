#!/usr/bin/env python3
"""Exact Qualcomm clock helper host tests; callback wiring checked as source."""
import pathlib,subprocess,tempfile,sys
s=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
 i=s.index(anchor);return s[i:s.index('\n}',i)+2]
helper=fn('static int ufs_qcom_enable_ref_unipro_clks(')
callback=fn('static int ufs_qcom_setup_clocks(')
assert 'err = ufs_qcom_enable_ref_unipro_clks(host);\n\t\t\tif (err)\n\t\t\t\treturn err;' in callback
for field in ('ref_clki','core_unipro_clki'):
 assert f'if (host->{field}->enabled) {{\n\t\t\t\t\tclk_disable_unprepare(host->{field}->clk);\n\t\t\t\t\thost->{field}->enabled = false;' in callback
pre=r'''
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
struct clk {int refs, calls, err;};
struct ufs_clk_info {struct clk *clk;bool enabled;};
struct ufs_hba {void *dev;};
struct ufs_qcom_host {struct ufs_hba *hba;struct ufs_clk_info *ref_clki,*core_unipro_clki;};
#define dev_err(...) ((void)0)
static int clk_prepare_enable(struct clk *clk){
 clk->calls++;if(clk->err)return clk->err;
 assert(!clk->refs);clk->refs++;return 0;
}
'''
post=r'''
static struct clk r,u;
static struct ufs_clk_info ref,uni;
static struct ufs_hba hba;
static struct ufs_qcom_host host;
static void reset(bool a,bool b){
 r=(struct clk){.refs=a};u=(struct clk){.refs=b};
 ref=(struct ufs_clk_info){.clk=&r,.enabled=a};
 uni=(struct ufs_clk_info){.clk=&u,.enabled=b};
 host=(struct ufs_qcom_host){.hba=&hba,.ref_clki=&ref,.core_unipro_clki=&uni};
}
static void consistent(void){assert(r.refs==ref.enabled&&u.refs==uni.enabled);}
int main(void){
 reset(0,0);assert(!ufs_qcom_enable_ref_unipro_clks(&host)&&r.calls==1&&u.calls==1&&ref.enabled&&uni.enabled);consistent();puts("PASS both clocks enabled");
 reset(0,0);r.err=-EIO;assert(ufs_qcom_enable_ref_unipro_clks(&host)==-EIO&&r.calls==1&&!u.calls&&!ref.enabled&&!uni.enabled);consistent();puts("PASS ref error preserved, unipro not attempted");
 reset(0,0);u.err=-EAGAIN;assert(ufs_qcom_enable_ref_unipro_clks(&host)==-EAGAIN&&r.calls==1&&u.calls==1&&ref.enabled&&!uni.enabled);consistent();puts("PASS partial acquisition recorded truthfully");
 u.err=0;assert(!ufs_qcom_enable_ref_unipro_clks(&host)&&r.calls==1&&u.calls==2&&ref.enabled&&uni.enabled);consistent();puts("PASS retry avoids duplicate ref acquisition");
 reset(1,1);assert(!ufs_qcom_enable_ref_unipro_clks(&host)&&!r.calls&&!u.calls);consistent();puts("PASS preexisting clocks untouched");
 reset(1,0);u.err=-ENOMEM;assert(ufs_qcom_enable_ref_unipro_clks(&host)==-ENOMEM&&!r.calls&&u.calls==1&&ref.enabled&&!uni.enabled);consistent();puts("PASS unipro error preserves previously enabled ref");
 reset(0,1);r.err=-ETIMEDOUT;assert(ufs_qcom_enable_ref_unipro_clks(&host)==-ETIMEDOUT&&r.calls==1&&!u.calls&&!ref.enabled&&uni.enabled);consistent();puts("PASS ref error preserves previously enabled unipro");
 puts("7 Qualcomm clock helper host checks PASS; callback wiring source-checked; no hardware or kernel compilation");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';p.write_text(pre+helper+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
