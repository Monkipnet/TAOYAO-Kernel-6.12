#!/usr/bin/env python3
"""Host mock tests of exact UFS crypto profile admission helper."""
import pathlib, subprocess, sys, tempfile
s=pathlib.Path(sys.argv[1]).read_text()
i=s.index('static int ufs_qcom_init_crypto_profile(')
fn=s[i:s.index('\n}',i)+2]
assert 'err = ufs_qcom_init_crypto_profile(host);\n\tif (err)\n\t\tgoto out_disable_parent_vreg;' in s
pre=r'''
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#define IS_ENABLED(x) (x)
#define UFSHCD_CAP_CRYPTO 1
#define BLK_CRYPTO_KEY_TYPE_HW_WRAPPED 2
#define BLK_ENCRYPTION_MODE_AES_256_XTS 1
struct device {void *of_node;};
struct ufs_hba {struct device *dev;unsigned caps;struct {unsigned key_types_supported,modes_supported[2];} crypto_profile;};
struct ufs_qcom_host {struct ufs_hba *hba;};
static int required,ice_err,profile_err,ice_calls,profile_calls,logs;
static bool of_property_read_bool(void *node,const char *name){(void)node;(void)name;return required;}
static int ufs_qcom_ice_init(struct ufs_qcom_host *host){assert(host);ice_calls++;return ice_err;}
static int ufshcd_qti_hba_init_crypto_capabilities(struct ufs_hba *hba){assert(hba);profile_calls++;return profile_err;}
#define dev_err(dev,...) do {assert(dev);logs++;} while(0)
'''
post=r'''
static struct device dev;
static struct ufs_hba hba;
static struct ufs_qcom_host host={&hba};
static void reset(void){hba=(struct ufs_hba){.dev=&dev,.caps=1,.crypto_profile={.key_types_supported=2,.modes_supported={0,4096}}};required=1;ice_err=profile_err=ice_calls=profile_calls=logs=0;}
int main(void){
 reset();ice_err=-EAGAIN;assert(ufs_qcom_init_crypto_profile(&host)==-EAGAIN&&ice_calls==1&&!profile_calls);puts("PASS ICE error stops profile init");
 reset();profile_err=-ENOMEM;assert(ufs_qcom_init_crypto_profile(&host)==-ENOMEM&&ice_calls==1&&profile_calls==1);puts("PASS profile allocation error");
 reset();required=0;hba.caps=0;assert(!ufs_qcom_init_crypto_profile(&host)&&!logs);puts("PASS optional unsupported crypto");
 reset();required=0;profile_err=-EIO;assert(ufs_qcom_init_crypto_profile(&host)==-EIO);puts("PASS optional profile actual error propagated");
 reset();hba.caps=0;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP&&logs==1);puts("PASS required capability absent");
 reset();hba.crypto_profile.key_types_supported=1;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP);puts("PASS required wrapped key absent");
 reset();hba.crypto_profile.modes_supported[1]=0;assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP);puts("PASS required AES XTS absent");
 reset();
#if defined(CONFIG_SCSI_UFS_CRYPTO) && CONFIG_SCSI_UFS_CRYPTO_QTI
 assert(!ufs_qcom_init_crypto_profile(&host)&&!logs);
#else
 assert(ufs_qcom_init_crypto_profile(&host)==-EOPNOTSUPP&&logs==1);
#endif
 puts("PASS configured capability policy");
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 f=pathlib.Path(d)/'test.c'; f.write_text(pre+fn+post)
 for flags in [[],['-DCONFIG_SCSI_UFS_CRYPTO=1','-DCONFIG_SCSI_UFS_CRYPTO_QTI=0'],['-DCONFIG_SCSI_UFS_CRYPTO=1','-DCONFIG_SCSI_UFS_CRYPTO_QTI=1']]:
  exe=pathlib.Path(d)/'test';subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-pie','-no-pie',*flags,str(f),'-o',str(exe)],check=True)
  subprocess.run([str(exe)],check=True)
print('24 profile host checks PASS across three config variants')
