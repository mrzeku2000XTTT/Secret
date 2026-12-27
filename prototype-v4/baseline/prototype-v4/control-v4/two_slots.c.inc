/* V4 owner-only synthetic gateway. Primary unchanged POSIX behavior plus a
 * second read-only slot solely for a separately enrolled V3 endpoint. Both
 * use real flock. Primary remains locked until secondary has closed.
 * Always release in reverse order. No fallback read of arbitrary paths. */
static pthread_mutex_t v4_gate=PTHREAD_MUTEX_INITIALIZER;
#define V4_RO (1<<30)
static int ro(int32_t tok){return tok>0&&(tok&V4_RO)!=0;}
int32_t secret_durable_open_mode(const uint8_t *path,size_t n,int32_t mode){
 pthread_mutex_lock(&v4_gate);int r;
 if(mode==4){
  char endpoint[128];
  if(!current||anchored(current)!=0||!root_name(path,n,endpoint)||strcmp(root_leaf,endpoint)==0){r=ERR_PERMISSION;}
  else{r=v4r_secret_durable_open_mode(path,n,MODE_READ);if(r>0){if(open_mode!=MODE_READ&&v4r_observed_pending){v4r_secret_durable_close(r);r=ERR_PENDING;}else r|=V4_RO;}}
 }else if(mode<0||mode>MODE_RECOVER)r=ERR_PERMISSION;
 else r=v4p_secret_durable_open_mode(path,n,mode);
 pthread_mutex_unlock(&v4_gate);return r;
}
int32_t secret_durable_open(const uint8_t *p,size_t n){return secret_durable_open_mode(p,n,MODE_WRITE);}
int32_t secret_durable_close(int32_t tok){
 pthread_mutex_lock(&v4_gate);int r=ro(tok)?v4r_secret_durable_close(tok&~V4_RO):v4r_current?ERR_BUSY:v4p_secret_durable_close(tok);pthread_mutex_unlock(&v4_gate);return r;
}
/* Ordinary cleanup cannot decide whether an interrupted file encodes newer
 * signed knowledge. Never erase it blindly even for a trusted operator. */
static const char v4_candidate[]="@pending-ledger";
static int special(const uint8_t *name,size_t n){return name&&n==sizeof(v4_candidate)-1&&!memcmp(name,v4_candidate,n);}
static int verified_pending_meta(int tok){
 int r=anchored(tok);if(r)return r;if(open_mode!=MODE_RECOVER)return ERR_PERMISSION;
 struct stat q;r=inspect_pending(&q);if(r<0)return r;if(r!=observed_pending)return ERR_STALE;
 if(!r)return ERR_MISSING;if(!stable_meta(&pending_snapshot,&q))return ERR_STALE;
 if(q.st_size<8||(uint64_t)q.st_size>CAP)return ERR_PENDING;
 return 0;
}
/* This is not a generic dotfile read. No pending bytes are returned before
 * checking metadata and the ledger tag; post-read failures scrub the buffer. */
static int read_candidate(int tok,uint8_t*out,size_t cap){
 int r=verified_pending_meta(tok);if(r)return r;
 if(!out||cap==0||cap>CAP)return ERR_BOUNDS;
 r=get_file(pending_name,out,cap,0);
 if(r<0){memset(out,0,cap);return r;}
 if(r<8||memcmp(out,"SECGWL04",8)||verified_pending_meta(tok)!=0){memset(out,0,cap);return ERR_PENDING;}
 return r;
}
static int discard_verified(int tok,const uint8_t*old,size_t n,const uint8_t*next,size_t nn,int32_t imm){
 (void)next;if(ro(tok)||!old||n<8||n>CAP||nn!=0||imm!=1||memcmp(old,"SECGWL04",8))return ERR_PERMISSION;
 uint8_t*b=malloc(n);if(!b)return ERR_IO;int r=read_candidate(tok,b,n);
 if(r>0){if((size_t)r!=n||memcmp(b,old,n))r=ERR_STALE;else r=v4p_secret_durable_recover_pending(tok)==1?0:ERR_UNKNOWN;}
 memset(b,0,n);free(b);return r;
}
int32_t secret_durable_recover_pending(int32_t tok){
 pthread_mutex_lock(&v4_gate);int r=ro(tok)?ERR_PERMISSION:verified_pending_meta(tok);
 if(r==ERR_MISSING)r=0;else if(r==0)r=ERR_PENDING;pthread_mutex_unlock(&v4_gate);return r;
}
int32_t secret_durable_exists(int32_t tok,const uint8_t *p,size_t n){pthread_mutex_lock(&v4_gate);int r=ro(tok)?v4r_secret_durable_exists(tok&~V4_RO,p,n):v4p_secret_durable_exists(tok,p,n);pthread_mutex_unlock(&v4_gate);return r;}
int32_t secret_durable_read(int32_t tok,const uint8_t *p,size_t n,uint8_t *o,size_t cap){pthread_mutex_lock(&v4_gate);int r=special(p,n)?(ro(tok)?ERR_PERMISSION:read_candidate(tok,o,cap)):ro(tok)?v4r_secret_durable_read(tok&~V4_RO,p,n,o,cap):v4p_secret_durable_read(tok,p,n,o,cap);pthread_mutex_unlock(&v4_gate);return r;}
int32_t secret_durable_replace(int32_t tok,const uint8_t *p,size_t n,const uint8_t *old,size_t on,const uint8_t *v,size_t vn,int32_t imm){pthread_mutex_lock(&v4_gate);int r=ro(tok)?ERR_PERMISSION:special(p,n)?discard_verified(tok,old,on,v,vn,imm):v4p_secret_durable_replace(tok,p,n,old,on,v,vn,imm);pthread_mutex_unlock(&v4_gate);return r;}
