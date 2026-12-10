#!/usr/bin/env python3
"""Host mock tests of exact patched key programming function; no device or real keys."""
import argparse,pathlib,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument("source",type=pathlib.Path);a=p.parse_args()
src=a.source.read_text();start=src.index("static int qcom_hwkm_program_key_v1(");end=src.index("static int qcom_hwkm_program_key_locked(",start)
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
#define INLINECRYPT_CTX "inline encryption key"
#define GP_KEYSLOT 140
#define TPKEY_SLOT_ICEMEM_SLAVE 0x92
#define SLOT_EMPTY_ERROR 0x1000
#define KEYMANAGER_ICE_MAP_SLOT(slot) ((slot)*2+10)
#define ICE_LUT_KEYS_CRYPTOCFG_R_16 0x4040
#define ICE_LUT_KEYS_CRYPTOCFG_OFFSET 0x80
#define round_up(x,y) (((x)+(y)-1)&~((y)-1))
#define pr_err(...) ((void)0)
#define wmb() ((void)0)
enum {MANAGED_KEY=1,ICEMEM_SLAVE,GENERIC_KEY,AES256_XTS,KEY_UNWRAP_IMPORT,SYSTEM_KDF};
struct hwkm_key_policy {int security_lvl,hw_destination,key_type,enc_allowed,dec_allowed,alg_allowed,km_by_nsec_allowed;};
struct hwkm_bsve {bool enabled,km_swc_en,km_child_key_policy_en;};
struct hwkm_cmd {int op;union {
 struct {u8 dks,kwk,wkb[68],sz;} unwrap;
 struct {u8 dks,kdk;struct hwkm_key_policy policy;struct hwkm_bsve bsve;u8 ctx[64];size_t sz;} kdf;
};};
struct hwkm_rsp {unsigned status;};
struct ice_mmio_data {void *ice_base_mmio;};
struct blk_crypto_key {unsigned size;u8 raw[101];};
union crypto_cfg {uint32_t regval[2];struct {u8 dusize,capidx,nop,cfge,dumb[4];};};
static struct ice_mmio_data mmio={(void*)1};
static int n,fail_at,fail_also,clocks,empty_slot,enabled,dest_cleanups,prefixed;
static char seq[32];
static void memzero_explicit(void *p,size_t len){volatile u8 *s=p;while(len--)*s++=0;}
static int record(char c){assert(n<30);seq[n++]=c;seq[n]=0;return (n==fail_at||n==fail_also)?-EIO:0;}
static int qti_hwkm_clocks(bool on){int r=record(on?'E':'D');if(!r)clocks=on;return r;}
static void ice_writel(void *base,uint32_t val,unsigned off){
 assert(clocks && base==mmio.ice_base_mmio && off==0x4040+0x80*3);
 if(val){assert(!enabled && val==0x80000208u);enabled=1;record('A');}
 else {enabled=0;record('C');}
}
static int qcom_hwkm_evict_slot(unsigned slot,bool dbl){
 assert(clocks);
 if(slot==GP_KEYSLOT){assert(!dbl);int r=record('G');return r?r:empty_slot?SLOT_EMPTY_ERROR:0;}
 assert(dbl && slot==KEYMANAGER_ICE_MAP_SLOT(3) && !enabled);
 dest_cleanups++;int r=record('X');return r?r:empty_slot?SLOT_EMPTY_ERROR:0;
}
static int qti_hwkm_handle_cmd(struct hwkm_cmd *cmd,struct hwkm_rsp *rsp){
 assert(clocks);(void)rsp;
 if(cmd->op==KEY_UNWRAP_IMPORT){
  assert(cmd->unwrap.sz==68 && cmd->unwrap.dks==GP_KEYSLOT && cmd->unwrap.kwk==TPKEY_SLOT_ICEMEM_SLAVE);
  assert(cmd->unwrap.wkb[0]==(prefixed?0x5a:0x23));return record('U');
 }
 assert(cmd->op==SYSTEM_KDF && !enabled);
 assert(cmd->kdf.dks==KEYMANAGER_ICE_MAP_SLOT(3) && cmd->kdf.kdk==GP_KEYSLOT);
 assert(cmd->kdf.policy.alg_allowed==AES256_XTS && cmd->kdf.sz==24);
 assert(!memcmp(cmd->kdf.ctx,"inline encryption key",21));
 return record('K');
}
'''
post=r'''
static void reset(void){n=fail_at=fail_also=clocks=empty_slot=dest_cleanups=prefixed=0;enabled=1;seq[0]=0;}
static int run(struct blk_crypto_key *k){return qcom_hwkm_program_key_v1(&mmio,k,3,8,2);}
int main(void){
 struct blk_crypto_key k={.size=68};memset(k.raw,0x23,sizeof(k.raw));memset(k.raw+32,0x5a,69);
 reset();assert(!run(&k));assert(!strcmp(seq,"EGUCXKGAD")&&enabled&&!clocks);puts("PASS wrapped success");
 reset();prefixed=1;k.size=100;assert(!run(&k));assert(!strcmp(seq,"EGUCXKGAD"));puts("PASS prefixed success");
 reset();k.size=68;empty_slot=1;assert(!run(&k));assert(enabled&&!clocks);puts("PASS already empty slots");
 reset();k.size=32;assert(run(&k)==-EINVAL&&!n);puts("PASS short key");
 reset();k.size=101;assert(run(&k)==-EINVAL&&!n);puts("PASS oversized key");
 k.size=68;
 const int fails[]={1,2,3,5,6,7};
 const char *expected[]={"E","EGGD","EGUGD","EGUCXGXD","EGUCXKGXD","EGUCXKGXD"};
 for(int i=0;i<6;i++){
  reset();fail_at=fails[i];assert(run(&k)<0);assert(!clocks&&!strcmp(seq,expected[i]));
  assert(enabled==(i<3));assert(dest_cleanups==(i<3?0:2));
  printf("PASS injected operation failure %d\n",fails[i]);
 }
 reset();fail_at=6;fail_also=8;assert(run(&k)<0);assert(!enabled&&!clocks&&dest_cleanups==2);puts("PASS failed destination cleanup keeps CFGE disabled");
 reset();fail_at=6;fail_also=7;assert(run(&k)<0);assert(!enabled&&!clocks&&dest_cleanups==2);puts("PASS failed scratch cleanup after KDF failure");
 puts("13 programming host checks PASS; no hardware or kernel compilation");
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    f=pathlib.Path(d)/"test.c";exe=pathlib.Path(d)/"test"
    f.write_text(pre+fn+post)
    subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-fsanitize=address,undefined","-g",str(f),"-o",str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
