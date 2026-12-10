#!/usr/bin/env python3
"""Host fault-injection test of the exact patched derive function, not hardware."""
import argparse, pathlib, subprocess, tempfile
p=argparse.ArgumentParser();p.add_argument("source",type=pathlib.Path);a=p.parse_args()
src=a.source.read_text()
start=src.index("int qcom_hwkm_derive_raw_secret_platform(")
end=src.index("EXPORT_SYMBOL_GPL(qcom_hwkm_derive_raw_secret_platform);",start)
fn=src[start:end]
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
typedef uint8_t u8;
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
enum {SW_KEY=1,ICEMEM_SLAVE,GENERIC_KEY,AES256_CBC,KEY_UNWRAP_IMPORT,SYSTEM_KDF,KEY_SLOT_RDWR};
struct hwkm_key_policy {int security_lvl,hw_destination,key_type,enc_allowed,dec_allowed,alg_allowed,km_by_nsec_allowed;};
struct hwkm_bsve {bool enabled,km_swc_en,km_child_key_policy_en;};
struct hwkm_cmd {int op; union {
 struct {u8 dks,kwk,wkb[68],sz;} unwrap;
 struct {u8 dks,kdk;struct hwkm_key_policy policy;struct hwkm_bsve bsve;u8 ctx[64];size_t sz;} kdf;
 struct {u8 slot;bool is_write;} rdwr;
};};
struct hwkm_rsp {unsigned status;struct {u8 key[32];size_t sz;} rdwr;};
struct ice_mmio_data {void *ice_hwkm_mmio;};
static struct ice_mmio_data ready={ (void*)1 };
static struct ice_mmio_data *mmio_data_ref;
static int qti_hwkm_lock, n, fail_at, bad_size, empty_slot, clocks;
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
'''
post=r'''
static void reset(void){n=fail_at=bad_size=empty_slot=clocks=0;seq[0]=0;mmio_data_ref=&ready;assert(!qti_hwkm_lock);}
static void check_bytes(const u8 *s,u8 expected){for(int i=0;i<32;i++)assert(s[i]==expected);}
int main(void){
 u8 wrapped[101], out[32];memset(wrapped,0x23,sizeof(wrapped));
 reset();assert(!qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32));assert(!strcmp(seq,"EGUSKRGSD"));check_bytes(out,0x5a);assert(!clocks&&!qti_hwkm_lock);puts("PASS valid hardware response");
 reset();empty_slot=1;assert(!qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32));check_bytes(out,0x5a);puts("PASS empty scratch slots");
 reset();mmio_data_ref=NULL;assert(!qcom_hwkm_derive_raw_secret_platform(wrapped,100,out,32));check_bytes(out,0x23);assert(!n);puts("PASS existing prefixed format");
 reset();mmio_data_ref=NULL;memset(out,0x77,32);assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32)==-EAGAIN);check_bytes(out,0);assert(!n&&!qti_hwkm_lock);puts("PASS missing probe");
 reset();struct ice_mmio_data not_ready={0};mmio_data_ref=&not_ready;assert(qcom_hwkm_derive_raw_secret_platform(wrapped,68,out,32)==-EAGAIN);check_bytes(out,0);assert(!n);puts("PASS missing ICE context");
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
 puts("19 host checks PASS; no hardware or kernel compilation");
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    f=pathlib.Path(d)/"test.c";exe=pathlib.Path(d)/"test"
    f.write_text(pre+fn+post)
    subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-fsanitize=address,undefined","-g",str(f),"-o",str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
