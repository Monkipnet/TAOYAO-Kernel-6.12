#!/usr/bin/env python3
"""Run host mocks against the actual patched get_keyslot function. Not kernel or device tests."""
import argparse,pathlib,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument("source",type=pathlib.Path);a=p.parse_args()
src=a.source.read_text();start=src.index("blk_status_t blk_crypto_get_keyslot(");end=src.index("\n/**",start)
fn=src[start:end]
pre=r'''
#include <assert.h>
#include <stdio.h>
#include <stddef.h>
#include <errno.h>
typedef int blk_status_t;
#define BLK_STS_OK 0
struct blk_crypto_key {int id;};
struct blk_crypto_keyslot {int slot_refs,idle_slot_node,hash_node;const struct blk_crypto_key *key;};
struct blk_crypto_profile;
struct ops {int (*keyslot_program)(struct blk_crypto_profile*,const struct blk_crypto_key*,int);};
struct blk_crypto_profile {int num_slots,lock,idle_slots,idle_slots_wait_queue;struct ops ll_ops;};
static struct blk_crypto_keyslot cell;
static int calls,err,hardware,wakes,unlinks,adds,removes;
static const struct blk_crypto_key old={1},new={2};
static void down_read(int *l){assert(!*l);*l=1;}
static void up_read(int *l){assert(*l==1);*l=0;}
static void blk_crypto_hw_enter(struct blk_crypto_profile *p){assert(!p->lock);p->lock=2;}
static void blk_crypto_hw_exit(struct blk_crypto_profile *p){assert(p->lock==2);p->lock=0;}
static int list_empty(int *p){return !*p;}
#define list_first_entry(head,type,member) (&cell)
#define wait_event(q,c) do {assert(c);} while(0)
#define atomic_set(p,n) (*(p)=(n))
static void blk_crypto_remove_slot_from_lru_list(struct blk_crypto_keyslot *s){assert(s==&cell&&s->idle_slot_node);s->idle_slot_node=0;removes++;}
static struct blk_crypto_keyslot *blk_crypto_find_and_grab_keyslot(struct blk_crypto_profile *p,const struct blk_crypto_key *k){
 assert(p->lock);
 if(cell.hash_node && cell.key==k){assert(hardware==k->id);cell.slot_refs++;if(cell.idle_slot_node)blk_crypto_remove_slot_from_lru_list(&cell);return &cell;}
 return NULL;
}
static int blk_crypto_keyslot_index(struct blk_crypto_keyslot *s){assert(s==&cell);return 0;}
static void hlist_del(int *n){assert(*n);*n=0;unlinks++;}
static int blk_crypto_hash_bucket_for_key(struct blk_crypto_profile *p,const struct blk_crypto_key *k){assert(p->lock==2);return k->id;}
static void hlist_add_head(int *n,int bucket){assert(!*n&&bucket);*n=1;adds++;}
static void wake_up(int *q){(void)q;wakes++;}
static int errno_to_blk_status(int e){return e;}
static int program(struct blk_crypto_profile *p,const struct blk_crypto_key *k,int slot){
 assert(p->lock==2&&slot==0&&cell.slot_refs==0&&cell.idle_slot_node);
 calls++;hardware=err?-1:k->id;return err;
}
'''
post=r'''
static struct blk_crypto_profile p;
static void reset(int cached){
 p=(struct blk_crypto_profile){.num_slots=1,.idle_slots=1,.ll_ops={program}};
 cell=(struct blk_crypto_keyslot){.idle_slot_node=1,.hash_node=cached,.key=cached?&old:NULL};
 calls=err=wakes=unlinks=adds=removes=0;hardware=cached?old.id:0;
}
int main(void){
 struct blk_crypto_keyslot *s;
 reset(1);err=-EIO;s=&cell;
 assert(blk_crypto_get_keyslot(&p,&new,&s)==-EIO&&!s);
 assert(!cell.key&&!cell.hash_node&&cell.idle_slot_node&&!cell.slot_refs&&!p.lock&&calls==1&&unlinks==1&&wakes==1&&!adds&&!removes);
 puts("PASS failed replacement forgets previous key");
 err=0;assert(!blk_crypto_get_keyslot(&p,&old,&s)&&s==&cell&&calls==2&&hardware==old.id&&cell.key==&old&&cell.hash_node&&cell.slot_refs==1&&!cell.idle_slot_node);
 puts("PASS retry old key reprograms hardware instead of stale cache hit");
 reset(0);err=-EAGAIN;s=&cell;assert(blk_crypto_get_keyslot(&p,&new,&s)==-EAGAIN&&!s&&!cell.key&&!cell.hash_node&&!unlinks&&wakes==1&&!p.lock&&cell.idle_slot_node);
 puts("PASS empty slot failure preserves idle state and error");
 reset(1);err=-EINVAL;assert(blk_crypto_get_keyslot(&p,&new,&s)==-EINVAL&&!s&&!cell.key);assert(blk_crypto_get_keyslot(&p,&new,&s)==-EINVAL&&!s&&calls==2&&unlinks==1&&wakes==2&&!p.lock);
 puts("PASS repeated failure does not double unlink");
 reset(1);assert(!blk_crypto_get_keyslot(&p,&new,&s)&&s==&cell&&cell.key==&new&&hardware==new.id&&calls==1&&unlinks==1&&adds==1&&removes==1&&!p.lock);
 puts("PASS successful replacement");
 reset(1);assert(!blk_crypto_get_keyslot(&p,&old,&s)&&s==&cell&&!calls&&!unlinks&&cell.slot_refs==1&&!p.lock);
 puts("PASS existing valid cache hit");
 reset(0);p.num_slots=0;s=&cell;assert(!blk_crypto_get_keyslot(&p,&new,&s)&&!s&&!calls&&!p.lock);
 puts("PASS no hardware slots");
 reset(0);assert(!blk_crypto_get_keyslot(&p,&new,&s)&&s==&cell&&cell.key==&new&&adds==1&&!unlinks&&hardware==new.id);
 puts("PASS successful empty slot programming");
 puts("8 cache host checks PASS; no hardware or kernel compilation");
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 f=pathlib.Path(d)/"test.c";exe=pathlib.Path(d)/"test"
 f.write_text(pre+fn+post)
 subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-fsanitize=address,undefined","-g",str(f),"-o",str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
