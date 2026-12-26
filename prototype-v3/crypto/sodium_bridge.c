/* Thin Linux native ABI bridge; all crypto is system libsodium 1.0.18.
   No key persistence, direct file/network calls, or substitute algorithms.
   Declarations match public libsodium 1.0.18 header signatures. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <dlfcn.h>
#include <pthread.h>
static int (*p_sodium_init)(void);
static const char * (*p_sodium_version_string)(void);
static void (*p_sodium_memzero)(void *, size_t);
static void (*p_randombytes_buf)(void *, size_t);
static int (*p_crypto_aead_xchacha20poly1305_ietf_encrypt)(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *,const unsigned char *);
static int (*p_crypto_aead_xchacha20poly1305_ietf_decrypt)(unsigned char *,unsigned long long *,unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
static int (*p_crypto_sign_seed_keypair)(unsigned char *,unsigned char *,const unsigned char *);
static int (*p_crypto_sign_detached)(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
static int (*p_crypto_sign_verify_detached)(const unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);
static int (*p_crypto_hash_sha256)(unsigned char *,const unsigned char *,unsigned long long);
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int initialized = 0;
static void load_provider(void) {
    /* Scope is the pinned system library on x86-64 Linux; do not search cwd or LD_LIBRARY_PATH. */
    void *h = dlopen("/lib/x86_64-linux-gnu/libsodium.so.23", RTLD_NOW|RTLD_LOCAL);
    if(!h)return;
    p_sodium_init = (int (*)(void))dlsym(h,"sodium_init"); if(!p_sodium_init)return;
    p_sodium_version_string = (const char * (*)(void))dlsym(h,"sodium_version_string"); if(!p_sodium_version_string)return;
    p_sodium_memzero = (void (*)(void *, size_t))dlsym(h,"sodium_memzero"); if(!p_sodium_memzero)return;
    p_randombytes_buf = (void (*)(void *, size_t))dlsym(h,"randombytes_buf"); if(!p_randombytes_buf)return;
    p_crypto_aead_xchacha20poly1305_ietf_encrypt = (int (*)(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *,const unsigned char *))dlsym(h,"crypto_aead_xchacha20poly1305_ietf_encrypt"); if(!p_crypto_aead_xchacha20poly1305_ietf_encrypt)return;
    p_crypto_aead_xchacha20poly1305_ietf_decrypt = (int (*)(unsigned char *,unsigned long long *,unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *))dlsym(h,"crypto_aead_xchacha20poly1305_ietf_decrypt"); if(!p_crypto_aead_xchacha20poly1305_ietf_decrypt)return;
    p_crypto_sign_seed_keypair = (int (*)(unsigned char *,unsigned char *,const unsigned char *))dlsym(h,"crypto_sign_seed_keypair"); if(!p_crypto_sign_seed_keypair)return;
    p_crypto_sign_detached = (int (*)(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *))dlsym(h,"crypto_sign_detached"); if(!p_crypto_sign_detached)return;
    p_crypto_sign_verify_detached = (int (*)(const unsigned char *,const unsigned char *,unsigned long long,const unsigned char *))dlsym(h,"crypto_sign_verify_detached"); if(!p_crypto_sign_verify_detached)return;
    p_crypto_hash_sha256 = (int (*)(unsigned char *,const unsigned char *,unsigned long long))dlsym(h,"crypto_hash_sha256"); if(!p_crypto_hash_sha256)return;
    if(p_sodium_init()<0||strcmp(p_sodium_version_string(),"1.0.18")!=0)return;
    initialized=1;
}
#define LIMIT 65536u
#define AAD_LIMIT 65536u
#define SIGN_LIMIT 131256u
static int ready(void) {
    return pthread_once(&once,load_provider)==0 && initialized;
}
static const uint8_t empty = 0;
static const uint8_t *nonempty(const uint8_t *p, size_t n) { return n ? p : &empty; }
static int valid(const uint8_t *p, size_t n) { return n==0 || p!=NULL; }
int32_t secret_sodium_enc(const uint8_t *k,size_t kl,const uint8_t *n,size_t nl,const uint8_t *a,size_t al,const uint8_t *m,size_t ml,uint8_t *c,size_t cl){
    unsigned long long actual=0;
    if(!ready()||!k||kl!=32||!n||nl!=24||!valid(a,al)||al>AAD_LIMIT||!valid(m,ml)||ml>LIMIT||!c||cl!=ml+16) return -1;
    if(p_crypto_aead_xchacha20poly1305_ietf_encrypt(c,&actual,nonempty(m,ml),ml,nonempty(a,al),al,NULL,n,k)!=0||actual!=cl){p_sodium_memzero(c,cl);return -1;}
    return 0;
}
int32_t secret_sodium_dec(const uint8_t *k,size_t kl,const uint8_t *n,size_t nl,const uint8_t *a,size_t al,const uint8_t *c,size_t cl,uint8_t *m,size_t ml){
    unsigned long long actual=0;
    uint8_t dummy=0;
    if(!ready()||!k||kl!=32||!n||nl!=24||!valid(a,al)||al>AAD_LIMIT||!c||cl<16||cl>LIMIT+16||!valid(m,ml)||ml!=cl-16) return -1;
    if(p_crypto_aead_xchacha20poly1305_ietf_decrypt(ml?m:&dummy,&actual,NULL,c,cl,nonempty(a,al),al,n,k)!=0||actual!=ml){if(ml)p_sodium_memzero(m,ml);return -1;}
    return 0;
}
int32_t secret_sodium_seed_keypair(const uint8_t *seed,size_t sl,uint8_t *pk,size_t pl,uint8_t *sk,size_t kl){
    if(!ready()||!seed||sl!=32||!pk||pl!=32||!sk||kl!=64)return -1;
    if(p_crypto_sign_seed_keypair(pk,sk,seed)!=0){p_sodium_memzero(pk,pl);p_sodium_memzero(sk,kl);return -1;}
    return 0;
}
int32_t secret_sodium_sign(const uint8_t *sk,size_t kl,const uint8_t *m,size_t ml,uint8_t *sig,size_t sl){
    unsigned long long actual=0;
    if(!ready()||!sk||kl!=64||!valid(m,ml)||ml>SIGN_LIMIT||!sig||sl!=64)return -1;
    if(p_crypto_sign_detached(sig,&actual,nonempty(m,ml),ml,sk)!=0||actual!=sl){p_sodium_memzero(sig,sl);return -1;}
    return 0;
}
int32_t secret_sodium_verify(const uint8_t *pk,size_t pl,const uint8_t *m,size_t ml,const uint8_t *sig,size_t sl){
    if(!ready()||!pk||pl!=32||!valid(m,ml)||ml>SIGN_LIMIT||!sig||sl!=64)return -1;
    return p_crypto_sign_verify_detached(sig,nonempty(m,ml),ml,pk)==0?0:-1;
}
int32_t secret_sodium_hash(const uint8_t *m,size_t ml,uint8_t *out,size_t ol){
    if(!ready()||!valid(m,ml)||ml>SIGN_LIMIT||!out||ol!=32)return -1;
    if(p_crypto_hash_sha256(out,nonempty(m,ml),ml)!=0){p_sodium_memzero(out,ol);return -1;}
    return 0;
}
int32_t secret_sodium_random(uint8_t *out,size_t ol){
    if(!ready()||!out||(ol!=24&&ol!=32))return -1;
    p_randombytes_buf(out,ol);return 0;
}
