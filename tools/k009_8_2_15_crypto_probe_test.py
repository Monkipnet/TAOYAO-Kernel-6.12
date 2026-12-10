#!/usr/bin/env python3
"""Host mocks of exact Qualcomm ICE/profile probe functions; no hardware."""
import pathlib,subprocess,tempfile,sys
s=pathlib.Path(sys.argv[1]).read_text()
def fn(anchor):
 i=s.index(anchor);return s[i:s.index('\n}',i)+2]
functions=fn('static int ufs_qcom_ice_init(')+'\n'+fn('static int ufs_qcom_init_crypto_profile(')
assert 'err = ufs_qcom_init_crypto_profile(host);' in s
assert 'UFS crypto profile initialization failed\\n");\n\t\tgoto out_disable_parent_vreg;' in s
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#define EPROBE_DEFER 517
#define CONFIG_SCSI_UFS_CRYPTO 1
#define CONFIG_SCSI_UFS_CRYPTO_QTI 1
#define IS_ENABLED(x) (x)
#define UFSHCD_CAP_CRYPTO 1
#define BLK_CRYPTO_KEY_TYPE_HW_WRAPPED 2
#define BLK_ENCRYPTION_MODE_AES_256_XTS 1
#define ERR_PTR(e) ((void*)(intptr_t)(e))
#define PTR_ERR(p) ((int)(intptr_t)(p))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define IS_ERR_OR_NULL(p) (!(p)||IS_ERR(p))
#define PTR_ERR_OR_ZERO(p) (IS_ERR(p)?PTR_ERR(p):0)
#define dev_warn(d,...) ((void)(d))
struct device {void *of_node;};
struct qcom_ice {bool hwkm;};
struct profile {unsigned key_types_supported,num_slots,modes_supported[2];};
struct ufs_hba {struct device *dev;unsigned caps;struct profile crypto_profile;};
struct ufs_qcom_host {struct ufs_hba *hba;struct qcom_ice *ice;};
static bool required,missing_cap,no_slots,no_mode,raw_only;
static int profile_err,calls,ice_calls;
static struct qcom_ice engine;
static struct qcom_ice *returned;
static bool of_property_read_bool(void *node,const char *name){(void)node;(void)name;return required;}
static struct qcom_ice *of_qcom_ice_get(struct device *dev){assert(dev);ice_calls++;return returned;}
static bool qcom_ice_hwkm_supported(struct qcom_ice *i){assert(i&&!IS_ERR(i));return i->hwkm;}
static int ufshcd_qti_hba_init_crypto_capabilities(struct ufs_hba *h){
 calls++;if(profile_err||missing_cap){h->caps&=~UFSHCD_CAP_CRYPTO;return profile_err;}
 if(h->caps&UFSHCD_CAP_CRYPTO){h->crypto_profile=(struct profile){.key_types_supported=raw_only?1:2,.num_slots=no_slots?0:32,.modes_supported={0,no_mode?0:4096}};}
 return 0;
}
'''
post=r'''
static struct device dev;
static struct ufs_hba h;
static struct ufs_qcom_host host;
static void reset(void){
 required=true;missing_cap=no_slots=no_mode=raw_only=false;profile_err=calls=ice_calls=0;
 engine.hwkm=true;returned=&engine;h=(struct ufs_hba){.dev=&dev};host=(struct ufs_qcom_host){.hba=&h};
}
int main(void){
 reset();assert(!ufs_qcom_init_crypto_profile(&host)&&calls==1&&host.ice==&engine&&h.caps==1);puts("PASS required profile");
 reset();returned=ERR_PTR(-EPROBE_DEFER);assert(ufs_qcom_init_crypto_profile(&host)==-EPROBE_DEFER&&!calls);puts("PASS defer");
 reset();returned=ERR_PTR(-EOPNOTSUPP);assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP&&!calls);puts("PASS required ICE unsupported");
 reset();returned=NULL;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP&&!calls);puts("PASS required ICE absent");
 reset();engine.hwkm=false;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP&&!calls);puts("PASS HWKM disabled");
 reset();profile_err=-ENOMEM;assert(ufs_qcom_init_crypto_profile(&host)==-ENOMEM&&calls==1);puts("PASS profile allocation error");
 reset();missing_cap=true;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP);puts("PASS missing controller capability");
 reset();no_slots=true;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP);puts("PASS no slots");
 reset();no_mode=true;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP);puts("PASS no AES-XTS");
 reset();raw_only=true;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP);puts("PASS raw-only profile rejected");
 reset();required=false;returned=NULL;assert(!ufs_qcom_init_crypto_profile(&host)&&calls==1&&!h.caps);puts("PASS optional ICE absent");
 reset();required=false;returned=ERR_PTR(-EOPNOTSUPP);assert(!ufs_qcom_init_crypto_profile(&host)&&calls==1&&!h.caps);puts("PASS optional unsupported ICE");
 reset();required=false;profile_err=-ENOMEM;assert(ufs_qcom_init_crypto_profile(&host)==-ENOMEM);puts("PASS optional profile real error propagated");
 puts("13 crypto probe host checks PASS; no hardware or kernel compilation");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';p.write_text(pre+functions+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
