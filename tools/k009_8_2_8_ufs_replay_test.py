#!/usr/bin/env python3
"""Compile exact checked replay, crypto-enable and HCE-start functions using host mocks."""
import pathlib,subprocess,tempfile,sys
root=pathlib.Path(sys.argv[1])
def function(path,anchor):
    s=(root/path).read_text();i=s.index(anchor);j=s.index('\n}',i)+2;return s[i:j]
fn='\n'.join([function('block/blk-crypto-profile.c','int blk_crypto_reprogram_all_keys_checked('),function('drivers/ufs/core/ufshcd-crypto.c','int ufshcd_crypto_enable('),function('drivers/ufs/core/ufshcd.c','static inline int ufshcd_hba_start(')])
pre=r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <errno.h>
typedef uint32_t u32;
#define UFSHCD_CAP_CRYPTO 1
#define UFSHCD_QUIRK_BROKEN_CRYPTO_ENABLE 2
#define CONTROLLER_ENABLE 1
#define CRYPTO_GENERAL_ENABLE 2
#define REG_CONTROLLER_ENABLE 8
struct blk_crypto_key {int id;};
struct slot {const struct blk_crypto_key *key;int refs;};
struct blk_crypto_profile;
struct ops {int (*keyslot_program)(struct blk_crypto_profile*,const struct blk_crypto_key*,unsigned);};
struct blk_crypto_profile {unsigned num_slots;int lock;struct slot slots[4];struct ops ll_ops;};
struct ufs_hba {unsigned caps,quirks;struct blk_crypto_profile crypto_profile;};
static int calls, errors[4], hook_err, hook_calls, writes, last;
static void down_write(int *l){assert(!*l);*l=1;}
static void up_write(int *l){assert(*l);*l=0;}
static int program(struct blk_crypto_profile *p,const struct blk_crypto_key *k,unsigned i){
 assert(p->lock&&p->slots[i].key==k);calls++;return errors[i];
}
static void trace_android_rvh_ufs_reprogram_all_keys(struct ufs_hba *h,int *e){(void)h;hook_calls++;*e=hook_err;}
static void ufshcd_writel(struct ufs_hba *h,u32 val,int reg){(void)h;assert(reg==REG_CONTROLLER_ENABLE);writes++;last=val;}
'''
post=r'''
static const struct blk_crypto_key a={1},b={2},c={3};
static struct ufs_hba h;
static void reset(void){
 h=(struct ufs_hba){.caps=1,.crypto_profile={.num_slots=4,.slots={{&a,2},{NULL,0},{&b,0},{&c,1}},.ll_ops={program}}};
 calls=hook_calls=writes=last=0;hook_err=-EOPNOTSUPP;
 for(int i=0;i<4;i++)errors[i]=0;
}
static void refs(void){assert(h.crypto_profile.slots[0].key==&a&&h.crypto_profile.slots[0].refs==2&&h.crypto_profile.slots[2].key==&b&&h.crypto_profile.slots[2].refs==0&&h.crypto_profile.slots[3].key==&c&&h.crypto_profile.slots[3].refs==1&&!h.crypto_profile.lock);}
int main(void){
 reset();assert(!ufshcd_hba_start(&h)&&calls==3&&writes==1&&last==3);refs();puts("PASS replay all populated slots");
 reset();errors[0]=-EIO;errors[2]=-ENOMEM;assert(ufshcd_hba_start(&h)==-EIO&&calls==3&&!writes);refs();puts("PASS first error preserved and no HCE write");
 reset();errors[3]=-EAGAIN;assert(ufshcd_hba_start(&h)==-EAGAIN&&calls==3&&!writes);refs();puts("PASS active slot failure");
 reset();errors[0]=7;assert(ufshcd_hba_start(&h)==-EIO&&!writes);refs();puts("PASS positive hardware error normalized");
 reset();h.crypto_profile.num_slots=0;assert(!ufshcd_hba_start(&h)&&!calls&&writes==1);puts("PASS no slots");
 reset();h.caps=0;assert(!ufshcd_hba_start(&h)&&!hook_calls&&!calls&&last==1);puts("PASS no crypto capability");
 reset();h.quirks=2;assert(!ufshcd_hba_start(&h)&&calls==3&&last==1);refs();puts("PASS broken crypto enable quirk");
 reset();h.quirks=2;errors[2]=-EIO;assert(ufshcd_hba_start(&h)==-EIO&&!writes);refs();puts("PASS quirk does not hide replay error");
 reset();hook_err=0;assert(!ufshcd_hba_start(&h)&&!calls&&hook_calls==1&&last==3);puts("PASS successful vendor hook");
 reset();hook_err=-ENOMEM;assert(ufshcd_hba_start(&h)==-ENOMEM&&!calls&&!writes);puts("PASS vendor hook error");
 reset();hook_err=1;assert(ufshcd_hba_start(&h)==-EIO&&!writes);puts("PASS invalid vendor hook status");
 reset();errors[0]=-EIO;assert(ufshcd_hba_start(&h)==-EIO&&!writes);refs();errors[0]=0;assert(!ufshcd_hba_start(&h)&&calls==6&&writes==1);refs();puts("PASS retry preserves all references");
 puts("12 UFS replay host checks PASS; no hardware or kernel compilation");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';p.write_text(pre+fn+post)
 subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-g',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
