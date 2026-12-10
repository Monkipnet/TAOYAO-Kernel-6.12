#!/usr/bin/env python3
"""Host fault-injection test of the exact patched derive function, not hardware."""
import argparse, pathlib, subprocess, tempfile
p=argparse.ArgumentParser();p.add_argument("source",type=pathlib.Path);a=p.parse_args()
src=a.source.read_text()
def extract(anchor):
    i=src.index(anchor)
    return src[i:src.index('\n}',i)+2]
fn='\n'.join(extract(a) for a in ['static bool qti_hwkm_is_ice_tpkey_set(', 'static bool qti_hwkm_init_required(', 'static int qti_hwkm_set_tpkey(', 'static int qti_hwkm_init(', 'static int qcom_hwkm_get_mmio_data(', 'static int qti_hwkm_ensure_ready_locked(', 'static int qcom_hwkm_derive_raw_secret_locked_base(', 'int qcom_hwkm_derive_raw_secret_platform(', 'int qcom_hwkm_derive_raw_secret_with_ice('])
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint32_t u32;
#define __iomem
#define pr_err(...) ((void)0)
#define pr_debug(...) ((void)0)
#define wmb() ((void)0)
#define KM_MASTER_TPKEY_SLOT 10
#define QCOM_ICE_HWKM_REG_OFFSET 0x8000
#define QTI_HWKM_ICE_RG_TZ_TPKEY_RECEIVE_STATUS 0x1020
#define QTI_HWKM_ICE_RG_TZ_KM_CTL 0x1000
#define ICE_LEGACY_MODE_EN_OTP 5
#define RAW_SECRET_SIZE 32
#define KEY_WRAPPED_SIZE 68
#define HWKM_MAX_BLOB_SIZE 68
#define HWKM_MAX_CTX_SIZE 64
#define BYTE_ORDER_VAL 8
#define RAW_SECRET_CTX "raw secret"
#define GP_KEYSLOT 140
#define RAW_SECRET_KEYSLOT 141
#define TPKEY_SLOT_ICEMEM_SLAVE 0x92
#define SLOT_EMPTY_ERROR 0x1000
#define round_up(x,y) (((x)+(y)-1)&~((y)-1))
enum {SW_KEY=1,ICEMEM_SLAVE,GENERIC_KEY,AES256_CBC,KEY_UNWRAP_IMPORT,SYSTEM_KDF,KEY_SLOT_RDWR,SET_TPKEY};
struct hwkm_key_policy {int security_lvl,hw_destination,key_type,enc_allowed,dec_allowed,alg_allowed,km_by_nsec_allowed;};
struct hwkm_bsve {bool enabled,km_swc_en,km_child_key_policy_en;};
struct hwkm_cmd {int op; union {
 struct {u8 dks,kwk,wkb[68],sz;} unwrap;
 struct {u8 dks,kdk;struct hwkm_key_policy policy;struct hwkm_bsve bsve;u8 ctx[64];size_t sz;} kdf;
 struct {u8 slot;bool is_write;} rdwr;
 struct {u8 sks;} set_tpkey;
};};
struct hwkm_rsp {unsigned status;struct {u8 key[32];size_t sz;} rdwr;};
struct ice_mmio_data {void *ice_hwkm_mmio,*ice_base_mmio;};
static unsigned char ice_a[0x9000],ice_b[0x9000];
static struct ice_mmio_data ready;
static struct ice_mmio_data *mmio_data_ref;
static int qti_hwkm_lock, n, fail_at, bad_size, empty_slot, clocks;
static bool qti_hwkm_init_done;
static int init_calls,init_err,tp_err,tp_bad,receive_on,receive_off,receiving;
static u32 tp_status,legacy_mode;
static char seq[32];
static void memzero_explicit(void *p,size_t len){volatile u8 *s=p;while(len--)*s++=0;}
static void mutex_lock(int *l){assert(!*l);*l=1;}
static void mutex_unlock(int *l){assert(*l);*l=0;}
static int record(char c){assert(n<30);seq[n++]=c;seq[n]=0;return n==fail_at?-EIO:0;}
static int qti_hwkm_clocks(bool on){
 assert(qti_hwkm_lock);
 int r=record(on?'E':'D');
 if(!r)clocks=on;
 return r;
}
static int qcom_hwkm_evict_slot(unsigned slot,bool double_key){
 assert(clocks && qti_hwkm_lock && !double_key);
 assert(slot==GP_KEYSLOT || slot==RAW_SECRET_KEYSLOT);
 int r=record(slot==GP_KEYSLOT?'G':'S');
 return r?r:empty_slot?SLOT_EMPTY_ERROR:0;
}
static int qti_hwkm_handle_cmd(struct hwkm_cmd *cmd,struct hwkm_rsp *rsp){
 assert(clocks && qti_hwkm_lock);
 int r;
 switch(cmd->op){
 case SET_TPKEY:
  assert(receiving&&cmd->set_tpkey.sks==10);
  if(tp_err)return tp_err;
  tp_status=tp_bad?0:0x100;return 0;
 case KEY_UNWRAP_IMPORT:
  assert(cmd->unwrap.sz==68 && cmd->unwrap.dks==GP_KEYSLOT && cmd->unwrap.kwk==TPKEY_SLOT_ICEMEM_SLAVE);
  return record('U');
 case SYSTEM_KDF:
  assert(cmd->kdf.dks==RAW_SECRET_KEYSLOT && cmd->kdf.kdk==GP_KEYSLOT && cmd->kdf.policy.alg_allowed==AES256_CBC);
  assert(cmd->kdf.sz==16 && !memcmp(cmd->kdf.ctx,"raw secret",10));
  return record('K');
 case KEY_SLOT_RDWR:
  assert(cmd->rdwr.slot==RAW_SECRET_KEYSLOT && !cmd->rdwr.is_write);
  r=record('R');
  if(!r){memset(rsp->rdwr.key,0x5a,32);rsp->rdwr.sz=bad_size?33:32;}
  return r;
 default:assert(0);return -EINVAL;
 }
 }
static u32 qti_hwkm_readl(const struct ice_mmio_data *d,u32 reg,int dest){
 assert(clocks&&qti_hwkm_lock&&d->ice_base_mmio&&dest==ICEMEM_SLAVE);
 return reg==QTI_HWKM_ICE_RG_TZ_TPKEY_RECEIVE_STATUS?tp_status:legacy_mode;
}
static void qti_hwkm_enable_slave_receive_mode(const struct ice_mmio_data *d){assert(d==mmio_data_ref&&!receiving&&clocks&&qti_hwkm_lock);receiving=1;receive_on++;}
static void qti_hwkm_disable_slave_receive_mode(struct ice_mmio_data *d){assert(d==mmio_data_ref&&receiving&&clocks&&qti_hwkm_lock);receiving=0;receive_off++;}
static int qti_hwkm_ice_init_sequence(struct ice_mmio_data *d){assert(d==mmio_data_ref&&clocks&&qti_hwkm_lock);init_calls++;if(!init_err)legacy_mode=0;return init_err;}
'''
post=r'''
static void reset(void){n=fail_at=bad_size=empty_slot=clocks=0;seq[0]=0;ready=(struct ice_mmio_data){ice_a+0x8000,ice_a};mmio_data_ref=&ready;qti_hwkm_init_done=true;init_calls=init_err=tp_err=tp_bad=receive_on=receive_off=receiving=legacy_mode=0;tp_status=0x100;assert(!qti_hwkm_lock);}
static void check_bytes(const u8 *s,u8 expected){for(int i=0;i<32;i++)assert(s[i]==expected);}
int main(void){
 u8 wrapped[101], out[32];memset(wrapped,0x23,sizeof(wrapped));
 reset();assert(!qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32));assert(!strcmp(seq,"EGUSKRGSD"));check_bytes(out,0x5a);assert(!clocks&&!qti_hwkm_lock);puts("PASS valid hardware response");
 reset();empty_slot=1;assert(!qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32));check_bytes(out,0x5a);puts("PASS empty scratch slots");
 reset();mmio_data_ref=NULL;assert(!qcom_hwkm_derive_raw_secret_platform(wrapped,100,out,32));check_bytes(out,0x23);assert(!n);puts("PASS existing prefixed format");
 reset();mmio_data_ref=NULL;memset(out,0x77,32);assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32)==-EAGAIN);check_bytes(out,0);assert(!n&&!qti_hwkm_lock);puts("PASS missing probe");
 reset();struct ice_mmio_data not_ready={0};mmio_data_ref=&not_ready;assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32)==-EAGAIN);check_bytes(out,0);assert(!strcmp(seq,"ED")&&!clocks);puts("PASS missing ICE context");
 reset();assert(qcom_hwkm_derive_raw_secret_platform(NULL,68,out,32)==-EINVAL);check_bytes(out,0);puts("PASS null key");
 reset();assert(qcom_hwkm_derive_raw_secret_platform(wrapped,32,out,32)==-EINVAL);check_bytes(out,0);puts("PASS short key");
 reset();assert(qcom_hwkm_derive_raw_secret_platform(wrapped,101,out,32)==-EINVAL);check_bytes(out,0);puts("PASS oversized key");
 reset();assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,NULL,32)==-EINVAL);assert(!n);puts("PASS null output");
 reset();memset(out,0x77,32);assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,31)==-EINVAL);check_bytes(out,0x77);puts("PASS wrong output size");
 const char *expected[]={"E","EGGSD","EGUGSD","EGUSGSD","EGUSKGSD","EGUSKRGSD","EGUSKRGSD","EGUSKRGSD"};
 for(int i=1;i<=8;i++){
  reset();fail_at=i;memset(out,0x77,32);
  assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32)<0);
  check_bytes(out,0);assert(!clocks&&!qti_hwkm_lock);
  assert(!strcmp(seq,expected[i-1]));
  printf("PASS injected command/cleanup failure %d\n",i);
 }
 reset();bad_size=1;assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32)==-EIO);check_bytes(out,0);assert(!strcmp(seq,"EGUSKRGSD"));puts("PASS invalid response size");
 reset();ready=(struct ice_mmio_data){0};qti_hwkm_init_done=false;tp_status=0;assert(!qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32));check_bytes(out,0x5a);assert(init_calls==1&&qti_hwkm_init_done&&receive_on==1&&receive_off==1&&!receiving&&!clocks&&ready.ice_base_mmio==ice_a);puts("PASS first derive before programming any slot");
 reset();ready=(struct ice_mmio_data){0};qti_hwkm_init_done=false;init_err=-EIO;assert(qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)==-EIO);check_bytes(out,0);assert(!qti_hwkm_init_done&&!ready.ice_base_mmio&&!ready.ice_hwkm_mmio&&!receive_on&&!clocks);puts("PASS initialization failure clears mapping");
 reset();tp_status=0;tp_err=-ETIMEDOUT;assert(qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)==-ETIMEDOUT);check_bytes(out,0);assert(receive_on==1&&receive_off==1&&!receiving&&!qti_hwkm_init_done&&!ready.ice_base_mmio&&!clocks);puts("PASS TP-key command error disables receive");
 reset();tp_status=0;tp_err=3;assert(qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)==-EIO);check_bytes(out,0);assert(receive_on==1&&receive_off==1&&!receiving);puts("PASS positive TP-key status normalized");
 reset();tp_status=0;tp_bad=1;assert(qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)==-EIO);check_bytes(out,0);assert(receive_on==1&&receive_off==1&&!receiving&&!qti_hwkm_init_done);puts("PASS missing receive status fails closed");
 reset();assert(qcom_hwkm_derive_raw_secret_with_ice(ice_b,wrapped,68,out,32)==-EBUSY);check_bytes(out,0);assert(!init_calls&&ready.ice_base_mmio==ice_a&&qti_hwkm_init_done&&!clocks);puts("PASS conflicting ICE base rejected");
 reset();legacy_mode=1u<<5;assert(!qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)&&init_calls==1&&receive_on==1&&receive_off==1);puts("PASS legacy mode after reset forces reinit");
 reset();tp_status=0;tp_bad=1;assert(qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)==-EIO);tp_bad=0;n=0;assert(!qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)&&init_calls==2&&receive_on==2&&receive_off==2&&qti_hwkm_init_done&&!clocks);check_bytes(out,0x5a);puts("PASS retry with explicit ICE base");
 reset();assert(!qcom_hwkm_derive_raw_secret_with_ice(ice_a,wrapped,68,out,32)&&!init_calls&&!receive_on&&!clocks);puts("PASS ready hardware skips redundant initialization");
 puts("28 HWKM first-use host checks PASS; no hardware or kernel compilation");
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    f=pathlib.Path(d)/"test.c";exe=pathlib.Path(d)/"test"
    f.write_text(pre+fn+post)
    subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-fsanitize=address,undefined","-g",str(f),"-o",str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
