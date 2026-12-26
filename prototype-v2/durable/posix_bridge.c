/* SECRET-IVY-002. Thin Linux/POSIX filesystem ABI. No cryptography, sockets,
 * command execution, private key handling or arbitrary path API.
 * Contract: trusted private EUID-owned lab directory under /tmp, all clients
 * use this single-writer flock. Not hostile same-UID or power-loss certification. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <linux/fs.h>
#include <pthread.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#ifdef SECRET_DURABLE_TEST_HOOKS
/* Test harness alone defines this, production build contains no branch. */
extern void secret_durable_test_barrier(int stage);
#define TEST_BARRIER(n) secret_durable_test_barrier(n)
#else
#define TEST_BARRIER(n) ((void)0)
#endif
#define CAP (8u*1024u*1024u)
#define ERR_PATH -1
#define ERR_PERMISSION -2
#define ERR_BUSY -3
#define ERR_MISSING -4
#define ERR_EXISTING -5
#define ERR_STALE -6
#define ERR_BOUNDS -7
#define ERR_IO -8
#define ERR_UNKNOWN -9
#define ERR_CORRUPT -10
static pthread_mutex_t mu=PTHREAD_MUTEX_INITIALIZER;
static int basefd=-1, dirfd=-1, lockfd=-1, current=0, serial=0;
static char root_leaf[128];
static const char lock_name[]=".secret.lock";
static const char pending_name[]=".secret.pending";
static int allowed(uint8_t x){return (x>='a'&&x<='z')||(x>='A'&&x<='Z')||(x>='0'&&x<='9')||x=='-'||x=='_';}
static int leaf(const uint8_t *p,size_t n,char out[129]){
 if(!p||!n||n>128||!allowed(p[0])||p[0]=='-'||p[0]=='_')return 0;
 for(size_t i=0;i<n;i++)if(!allowed(p[i])&&p[i]!='.')return 0;
 memcpy(out,p,n);out[n]='\0';return 1;
}
static int root_name(const uint8_t *p,size_t n,char out[128]){
 const char prefix[]="/tmp/secret-ivy002-";size_t k=sizeof(prefix)-1;
 if(!p||n<=k||n>k+96||memcmp(p,prefix,k))return 0;
 for(size_t i=k;i<n;i++)if(!allowed(p[i]))return 0;
 memcpy(out,p+5,n-5);out[n-5]='\0';return 1;
}
static int same_inode(const struct stat *a,const struct stat *b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino;}
static int stable_meta(const struct stat *a,const struct stat *b){return same_inode(a,b)&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size&&a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;}
static int good_dir(const struct stat *s){return S_ISDIR(s->st_mode)&&s->st_uid==geteuid()&&(s->st_mode&07777)==0700;}
static int good_file(const struct stat *s){return S_ISREG(s->st_mode)&&s->st_uid==geteuid()&&(s->st_mode&07777)==0600&&s->st_nlink==1&&s->st_size>=0;}
/* System /tmp is root-owned sticky; sandbox private /tmp can instead be EUID-owned with no group/other write. */
static int good_base(const struct stat *s){return S_ISDIR(s->st_mode)&&((s->st_uid==0&&(s->st_mode&01000)!=0)||(s->st_uid==geteuid()&&(s->st_mode&0022)==0));}
static int syncfd(int f){int r;do{r=fsync(f);}while(r<0&&errno==EINTR);return r;}
static void reset(void){if(lockfd>=0)close(lockfd);if(dirfd>=0)close(dirfd);if(basefd>=0)close(basefd);lockfd=dirfd=basefd=-1;current=0;root_leaf[0]=0;}
static int anchored(int token){
 struct stat b,df,pf,l,pl;
 if(token<=0||token!=current||basefd<0||dirfd<0||lockfd<0)return ERR_STALE;
 if(fstat(basefd,&b)||!good_base(&b)||fstat(dirfd,&df)||!good_dir(&df)||fstatat(basefd,root_leaf,&pf,AT_SYMLINK_NOFOLLOW)||!good_dir(&pf)||!same_inode(&df,&pf))return ERR_PERMISSION;
 if(fstat(lockfd,&l)||!good_file(&l)||l.st_size!=0||fstatat(dirfd,lock_name,&pl,AT_SYMLINK_NOFOLLOW)||!good_file(&pl)||!same_inode(&l,&pl))return ERR_PERMISSION;
 return 0;
}
static int clean_pending(void){
 struct stat s;
 if(fstatat(dirfd,pending_name,&s,AT_SYMLINK_NOFOLLOW)<0)return errno==ENOENT?0:ERR_IO;
 if(!good_file(&s)||s.st_size>CAP)return ERR_CORRUPT;
 if(unlinkat(dirfd,pending_name,0)||syncfd(dirfd))return ERR_UNKNOWN;
 return 0;
}
int32_t secret_durable_open(const uint8_t *path,size_t n){
 pthread_mutex_lock(&mu);int r=ERR_IO,created=0;struct stat b,d,p,l;
 if(current){r=ERR_BUSY;goto done;}
 if(!root_name(path,n,root_leaf)){r=ERR_PATH;goto done;}
 basefd=open("/tmp",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(basefd<0||fstat(basefd,&b)||!good_base(&b)){r=ERR_PERMISSION;goto fail;}
 dirfd=openat(basefd,root_leaf,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(dirfd<0||fstat(dirfd,&d)||!good_dir(&d)||fstatat(basefd,root_leaf,&p,AT_SYMLINK_NOFOLLOW)||!good_dir(&p)||!same_inode(&d,&p)){r=ERR_PERMISSION;goto fail;}
 lockfd=openat(dirfd,lock_name,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
 if(lockfd<0&&errno==EEXIST)lockfd=openat(dirfd,lock_name,O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);else if(lockfd>=0)created=1;
 if(lockfd<0){r=ERR_PERMISSION;goto fail;}
 if(created&&fchmod(lockfd,0600)){r=ERR_PERMISSION;goto fail;}
 if(fstat(lockfd,&l)||!good_file(&l)||l.st_size!=0){r=ERR_PERMISSION;goto fail;}
 if(flock(lockfd,LOCK_EX|LOCK_NB)){r=(errno==EWOULDBLOCK||errno==EAGAIN)?ERR_BUSY:ERR_IO;goto fail;}
 if(serial==INT_MAX){r=ERR_BOUNDS;goto fail;}current=++serial;
 r=anchored(current);if(r)goto fail;
 if(created&&(syncfd(lockfd)||syncfd(dirfd))){r=ERR_UNKNOWN;goto fail;}
 r=clean_pending();if(r)goto fail;
 r=anchored(current);if(r)goto fail;
 r=current;goto done;
fail:reset();
done:pthread_mutex_unlock(&mu);return r;
}
int32_t secret_durable_close(int32_t token){pthread_mutex_lock(&mu);int r=token>0&&token==current?0:ERR_STALE;if(!r)reset();pthread_mutex_unlock(&mu);return r;}
/* Load exact path inode and bytes under the anchored dir; final re-read path
 * metadata. No stat-follow, no regular/nonregular type confusion, no hardlinks. */
static int get_file(const char *name,uint8_t *out,size_t cap,int fsync_on_read){
 struct stat path,st,after,check;
 if(fstatat(dirfd,name,&path,AT_SYMLINK_NOFOLLOW)<0)return errno==ENOENT?ERR_MISSING:ERR_IO;
 if(!good_file(&path))return ERR_CORRUPT;
 if((uint64_t)path.st_size>cap||(uint64_t)path.st_size>CAP)return ERR_BOUNDS;
 int f=openat(dirfd,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);if(f<0)return ERR_CORRUPT;
 int r=ERR_CORRUPT;
 if(fstat(f,&st)||!good_file(&st)||!stable_meta(&path,&st))goto fin;
 size_t left=(size_t)st.st_size,pos=0;
 while(left){ssize_t z=read(f,out+pos,left);if(z<0&&errno==EINTR)continue;if(z<=0)goto fin;left-=(size_t)z;pos+=(size_t)z;}
 uint8_t excess;ssize_t ex;do{ex=read(f,&excess,1);}while(ex<0&&errno==EINTR);if(ex!=0)goto fin;
 if(fstat(f,&after)||fstatat(dirfd,name,&check,AT_SYMLINK_NOFOLLOW)||!stable_meta(&st,&after)||!stable_meta(&st,&check))goto fin;
 if(fsync_on_read&&(syncfd(f)||syncfd(dirfd))){r=ERR_UNKNOWN;goto fin;}
 r=(int)pos;
fin:close(f);return r;
}
int32_t secret_durable_exists(int32_t token,const uint8_t *name,size_t n){
 pthread_mutex_lock(&mu);char leafname[129];int r=anchored(token);struct stat s;
 if(r)goto done;if(!leaf(name,n,leafname)){r=ERR_PATH;goto done;}
 if(fstatat(dirfd,leafname,&s,AT_SYMLINK_NOFOLLOW)<0)r=errno==ENOENT?0:ERR_IO;else r=(good_file(&s)&&(uint64_t)s.st_size<=CAP)?1:ERR_CORRUPT;
 if(r>=0){int q=anchored(token);if(q)r=q;}
 done:pthread_mutex_unlock(&mu);return r;
}
int32_t secret_durable_read(int32_t token,const uint8_t *name,size_t n,uint8_t *out,size_t cap){
 pthread_mutex_lock(&mu);char s[129];int r=anchored(token);
 if(r)goto done;if(!leaf(name,n,s)){r=ERR_PATH;goto done;}if(!out||cap==0||cap>CAP){r=ERR_BOUNDS;goto done;}
 r=get_file(s,out,cap,0);if(r>=0){int q=anchored(token);if(q)r=q;}
 done:pthread_mutex_unlock(&mu);return r;
}
static int expect_file(const char *name,const uint8_t *prior,size_t pn,const uint8_t *next,size_t nn,int immutable,int final_recheck){
 size_t cap=pn>nn?pn:nn;
 if(cap==0||cap>CAP)return ERR_BOUNDS;
 uint8_t *b=malloc(cap);if(!b)return ERR_IO;
 int n=get_file(name,b,cap,0),r=0;
 if(n>=0){
  if(immutable){if((size_t)n!=nn||memcmp(b,next,nn))r=ERR_EXISTING;else r=1;}
  else if(!pn)r=ERR_EXISTING;
  else if((size_t)n!=pn||memcmp(b,prior,pn))r=ERR_STALE;
  else if(nn==pn&&!memcmp(b,next,nn))r=1;
 }else if(n==ERR_MISSING){if(pn!=0)r=ERR_MISSING;}
 else if(n==ERR_BOUNDS)r=immutable||!pn?ERR_EXISTING:ERR_STALE;
 else r=n;
 if(r==1&&!final_recheck){int z=get_file(name,b,cap,1);if(z<0||((size_t)z!=nn)||memcmp(b,next,nn))r=ERR_UNKNOWN;}
 free(b);return r;
}
/* Exact CAS under single writer; immutable relay uses renameat2 NOREPLACE.
 * fsync temp, atomic rename, fsync directory, then exact readback. A failure
 * after rename returns CommitUnknown; caller must reopen, not replay effect. */
int32_t secret_durable_replace(int32_t token,const uint8_t *name,size_t n,const uint8_t *prior,size_t pn,const uint8_t *next,size_t nn,int32_t immutable){
 pthread_mutex_lock(&mu);char s[129];int fd=-1,r=anchored(token),temp=0,renamed=0;
 if(r)goto done;if(!leaf(name,n,s)){r=ERR_PATH;goto done;}
 if(!next||nn==0||nn>CAP||pn>CAP||(pn&&!prior)||(immutable!=0&&immutable!=1)||(immutable&&pn)){r=ERR_BOUNDS;goto done;}
 r=expect_file(s,prior,pn,next,nn,immutable,0);if(r==1){r=0;goto finish;}if(r)goto done;
 fd=openat(dirfd,pending_name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);if(fd<0){r=ERR_EXISTING;goto done;}temp=1;
 struct stat st,pst;if(fchmod(fd,0600)||fstat(fd,&st)||!good_file(&st)){r=ERR_PERMISSION;goto done;}
 size_t at=0;while(at<nn){ssize_t z=write(fd,next+at,nn-at);if(z<0&&errno==EINTR)continue;if(z<=0){r=ERR_IO;goto done;}at+=(size_t)z;}
 if(syncfd(fd)){r=ERR_IO;goto done;}TEST_BARRIER(1);
 if((r=anchored(token)))goto done;
 if(fstat(fd,&st)||fstatat(dirfd,pending_name,&pst,AT_SYMLINK_NOFOLLOW)||!good_file(&st)||!stable_meta(&st,&pst)){r=ERR_CORRUPT;goto done;}
 r=expect_file(s,prior,pn,next,nn,immutable,1);if(r){if(r==1)r=ERR_STALE;goto done;}
 int rr;if(pn==0)rr=(int)syscall(SYS_renameat2,dirfd,pending_name,dirfd,s,RENAME_NOREPLACE);else rr=renameat(dirfd,pending_name,dirfd,s);
 if(rr<0){r=errno==EEXIST?ERR_EXISTING:ERR_IO;goto done;}renamed=1;temp=0;TEST_BARRIER(2);
 if(syncfd(dirfd)){r=ERR_UNKNOWN;goto done;}TEST_BARRIER(3);
 {uint8_t *readback=malloc(nn);if(!readback){r=ERR_UNKNOWN;goto done;}int z=get_file(s,readback,nn,0);r=(z==(int)nn&&!memcmp(next,readback,nn))?0:ERR_UNKNOWN;free(readback);}
 if(!r)TEST_BARRIER(4);
 finish:if(!r&&(r=anchored(token)))r=ERR_UNKNOWN;
 done:if(fd>=0)close(fd);if(temp&&!renamed){struct stat q;if(!fstatat(dirfd,pending_name,&q,AT_SYMLINK_NOFOLLOW)&&good_file(&q)){if(unlinkat(dirfd,pending_name,0)||syncfd(dirfd))r=ERR_UNKNOWN;}}if(renamed&&r)r=ERR_UNKNOWN;pthread_mutex_unlock(&mu);return r;
}
