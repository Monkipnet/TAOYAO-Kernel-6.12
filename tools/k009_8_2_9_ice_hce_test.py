#!/usr/bin/env python3
"""Host mocks of exact ICE helpers and HCE lifecycle functions; not device tests."""
import pathlib,subprocess,tempfile,sys
root=pathlib.Path(sys.argv[1])
def fn(path,anchor):
    s=(root/path).read_text();i=s.index(anchor);j=s.index('\n}',i)+2;return s[i:j]
q='drivers/ufs/host/ufs-qcom.c';u='drivers/ufs/core/ufshcd.c'
source=(root/q).read_text()
assert 'err = ufs_qcom_ice_enable(host);\n\t\tbreak;' in source
assert 'err = ufs_qcom_ice_resume(host);\n\tif (err)\n\t\treturn err;' in source
functions='\n'.join(fn(p,a) for p,a in [(q,'static inline int ufs_qcom_ice_enable('),(q,'static inline int ufs_qcom_ice_resume('),(u,'static int ufshcd_hba_execute_hce('),(u,'int ufshcd_hba_enable(')])
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#define UFSHCD_CAP_CRYPTO 1
#define UFSHCI_QUIRK_BROKEN_HCE 2
#define UFSHCD_UIC_MASK 4
enum {PRE_CHANGE,POST_CHANGE};
struct ufs_hba {unsigned caps,quirks;void *dev;struct {unsigned hba_enable_delay_us;} *vps;};
struct ufs_qcom_host {struct ufs_hba *hba;void *ice;};
static int enerr,reserr,preerr,posterr,starterr,reseterr,dmeerr,enable_calls,resume_calls,pre_calls,post_calls,start_calls,stops,irq_calls,reset_calls,dme_calls,link_off_calls,active;
#define dev_err(...) ((void)0)
static int qcom_ice_enable(void *p){assert(p);enable_calls++;return enerr;}
static int qcom_ice_resume(void *p){assert(p);resume_calls++;return reserr;}
static bool ufshcd_is_hba_active(struct ufs_hba *h){(void)h;return active;}
static void ufshcd_hba_stop(struct ufs_hba *h){(void)h;stops++;active=0;}
static void ufshcd_set_link_off(struct ufs_hba *h){(void)h;link_off_calls++;}
static int ufshcd_vops_hce_enable_notify(struct ufs_hba *h,int state){(void)h;if(state==PRE_CHANGE){pre_calls++;return preerr;}post_calls++;return posterr;}
static int ufshcd_hba_start(struct ufs_hba *h){(void)h;start_calls++;if(!starterr)active=1;return starterr;}
static void ufshcd_delay_us(unsigned a,unsigned b){(void)a;(void)b;}
static void usleep_range(unsigned a,unsigned b){(void)a;(void)b;}
static void ufshcd_enable_intr(struct ufs_hba *h,int mask){(void)h;assert(mask==4);irq_calls++;}
static int ufshcd_dme_reset(struct ufs_hba *h){(void)h;reset_calls++;return reseterr;}
static int ufshcd_dme_enable(struct ufs_hba *h){(void)h;dme_calls++;return dmeerr;}
'''
post=r'''
static struct ufs_hba h;
static struct ufs_qcom_host host;
static void reset(void){
 h=(struct ufs_hba){.caps=1,.vps=NULL};
 static typeof(*h.vps) vps={.hba_enable_delay_us=100};
 h.vps=&vps;host=(struct ufs_qcom_host){.hba=&h,.ice=(void*)1};
 enerr=reserr=preerr=posterr=starterr=reseterr=dmeerr=enable_calls=resume_calls=pre_calls=post_calls=start_calls=stops=irq_calls=reset_calls=dme_calls=link_off_calls=active=0;
}
int main(void){
 reset();enerr=-EIO;assert(ufs_qcom_ice_enable(&host)==-EIO&&h.caps==1&&enable_calls==1);puts("PASS ICE enable failure retains capability");
 reset();reserr=-EAGAIN;assert(ufs_qcom_ice_resume(&host)==-EAGAIN&&h.caps==1&&resume_calls==1);puts("PASS ICE resume failure retains capability");
 reset();h.caps=0;assert(!ufs_qcom_ice_enable(&host)&&!ufs_qcom_ice_resume(&host)&&!enable_calls&&!resume_calls&&!h.caps);puts("PASS existing no-crypto path");
 reset();assert(!ufs_qcom_ice_enable(&host)&&!ufs_qcom_ice_resume(&host)&&enable_calls==1&&resume_calls==1&&h.caps==1);puts("PASS successful ICE helpers");
 reset();preerr=-EIO;assert(ufshcd_hba_enable(&h)==-EIO&&pre_calls==1&&!start_calls&&!irq_calls&&!post_calls);puts("PASS normal PRE failure");
 reset();starterr=-EAGAIN;assert(ufshcd_hba_enable(&h)==-EAGAIN&&start_calls==1&&!irq_calls&&!post_calls);puts("PASS normal replay/start failure");
 reset();posterr=-EIO;assert(ufshcd_hba_enable(&h)==-EIO&&start_calls==1&&irq_calls==1&&post_calls==1&&stops==1&&!active);puts("PASS normal POST failure stops HCE");
 reset();assert(!ufshcd_hba_enable(&h)&&start_calls==1&&irq_calls==1&&post_calls==1&&!stops&&active);puts("PASS normal HCE success");
 reset();h.quirks=2;preerr=-EIO;assert(ufshcd_hba_enable(&h)==-EIO&&!reset_calls&&!irq_calls&&!dme_calls&&!post_calls);puts("PASS broken HCE PRE failure");
 reset();h.quirks=2;reseterr=-EIO;assert(ufshcd_hba_enable(&h)==-EIO&&reset_calls==1&&!dme_calls&&!post_calls);puts("PASS broken HCE DME reset failure");
 reset();h.quirks=2;dmeerr=-EAGAIN;assert(ufshcd_hba_enable(&h)==-EAGAIN&&reset_calls==1&&dme_calls==1&&!post_calls);puts("PASS broken HCE DME enable failure");
 reset();h.quirks=2;posterr=-EIO;assert(ufshcd_hba_enable(&h)==-EIO&&reset_calls==1&&dme_calls==1&&post_calls==1&&!start_calls);puts("PASS broken HCE POST failure");
 reset();h.quirks=2;assert(!ufshcd_hba_enable(&h)&&reset_calls==1&&dme_calls==1&&post_calls==1&&!start_calls);puts("PASS existing broken HCE success path");
 puts("13 ICE HCE host checks PASS; no hardware or kernel compilation");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';p.write_text(pre+functions+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
