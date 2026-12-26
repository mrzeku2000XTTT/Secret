/* TEST ONLY. Calls exact bridge compiled with stop-only hooks. Inputs are
 * generated public synthetic encrypted journal images, never a real key. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
int32_t secret_durable_open(const uint8_t *,size_t);
int32_t secret_durable_close(int32_t);
int32_t secret_durable_replace(int32_t,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t,int32_t);
static int target=0;
void secret_durable_test_barrier(int stage){if(stage==target){printf("BARRIER %d\n",stage);fflush(stdout);raise(SIGSTOP);}}
static unsigned char *read_fixture(const char *path,size_t *n){FILE *f=fopen(path,"rb");if(!f)return NULL;if(fseek(f,0,SEEK_END)){fclose(f);return NULL;}long len=ftell(f);if(len<=0||len>8*1024*1024||fseek(f,0,SEEK_SET)){fclose(f);return NULL;}unsigned char *p=malloc((size_t)len);if(!p){fclose(f);return NULL;}if(fread(p,1,(size_t)len,f)!=(size_t)len){free(p);fclose(f);return NULL;}fclose(f);*n=(size_t)len;return p;}
int main(int argc,char **argv){if(argc!=5)return 2;target=atoi(argv[4]);if(target<0||target>4)return 2;size_t pn=0,nn=0;unsigned char *prior=read_fixture(argv[2],&pn),*next=read_fixture(argv[3],&nn);if(!prior||!next)return 2;int token=secret_durable_open((const uint8_t*)argv[1],strlen(argv[1]));if(token<0){printf("OPEN %d\n",token);return 2;}const char name[]="agent.ledger";int r=secret_durable_replace(token,(const uint8_t*)name,strlen(name),prior,pn,next,nn,0);printf("REPLACE %d\n",r);secret_durable_close(token);free(prior);free(next);return r==0?0:2;}
