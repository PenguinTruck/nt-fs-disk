/* SPDX-License-Identifier: GPL-2.0-or-later */
/* nt-fs-disk: serves the files of a powered-off Windows disk image to nt-fs-host, speaking the same protocol as nt-fs-agent.
 * Copyright (C) 2026 mcg25035
 * This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later version.
 *
 * usage: nt-fs-disk (-t host:port | -u unixsocket) [-k tokenfile] [-i idle seconds before leaving] image.qcow2
 *        nt-fs-disk --scratch layer.qcow2 ... image.qcow2   for a suspended Windows: the image is only read, every change goes to the throw-away layer
 *        nt-fs-disk -c ...                      serve only if Windows was shut down cleanly, otherwise exit with 4
 *        nt-fs-disk --recover image.qcow2       undo a session that died half way; run it before Windows starts
 * exit codes: 0 ok, 1 failed, 2 wrong arguments, 3 image in use (Windows is running), 4 not shut down cleanly (-c) */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define HAVE_ENDIAN_H 1
#define HAVE_BYTESWAP_H 1
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/device.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/logfile.h>
#include <ntfs-3g/logging.h>
#include <ntfs-3g/ntfstime.h>
#include <ntfs-3g/reparse.h>
#include <ntfs-3g/security.h>
#include <ntfs-3g/unistr.h>
#include <ntfs-3g/volume.h>
#include "proto.h"
int xpress(const uint8_t*,size_t,uint8_t*,size_t); int lzx(const uint8_t*,size_t,uint8_t*,size_t);
#define HID ".nt-fs-disk-deleted-"
#define TAG_WOF 0x80000017u
#define TAG_LINK(t) ((t)==0xA000000Cu||(t)==0xA0000003u)
enum { E_NOENT=2, E_PATH=3, E_ACCESS=5, E_HANDLE=6, E_NOMEM=8, E_PROTECT=19, E_SHARE=32, E_EXISTS=183, E_PARAM=87, E_NAME=123, E_NOTEMPTY=145, E_NOTDIR=267, E_ISDIR=336, E_FULL=112, E_IO=1117, E_FUNC=1, E_NOTLINK=4390, E_MANY=4 };
static uint32_t we(void){ switch(errno){ case ENOENT:return E_NOENT; case EEXIST:return E_EXISTS; case ENOSPC:return E_FULL; case EACCES:case EPERM:return E_ACCESS; case ENOTDIR:return E_NOTDIR; case EISDIR:return E_ISDIR; case ENOTEMPTY:return E_NOTEMPTY; case ENOMEM:return E_NOMEM; case EINVAL:case ENAMETOOLONG:return E_NAME; case EROFS:return E_PROTECT; case EMLINK:return 1142; case EOPNOTSUPP:return 50; } fprintf(stderr,"nt-fs-disk: %s\n",strerror(errno)); return E_IO; }
static const char*img, *under;     /* under: with --scratch, the image below the layer */
 static uint64_t logged; static char dir[PATH_MAX], raw[PATH_MAX+8], logp[PATH_MAX+16]; static pid_t qsd; static int dfd=-1; static int64_t poff, psize;
static ntfs_volume*vol; static int rw, intx, whyro; static double lastop, txstart; static pthread_mutex_t big=PTHREAD_MUTEX_INITIALIZER;
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec/1e9; }

/* ---- the image: opened by qemu-storage-daemon, whose image lock also keeps a VM from starting meanwhile ---- */
static int run(char*out,size_t n,char*const a[]){ int p[2]; if(pipe2(p,O_CLOEXEC))return -1; pid_t c=fork(); if(!c){ dup2(p[1],1); dup2(p[1],2); execvp(a[0],a); _exit(127); } close(p[1]); size_t k=0; ssize_t r; char sink[4096]; while((r=read(p[0],k<n-1?out+k:sink,k<n-1?n-1-k:sizeof sink))>0)if(k<n-1)k+=r; out[k]=0; close(p[0]); int st; waitpid(c,&st,0); return WIFEXITED(st)?WEXITSTATUS(st):-1; }
#define RUN(o,...) run(o,sizeof o,(char*const[]){__VA_ARGS__,0})
static void escp(char*o,size_t n,const char*p){ size_t j=0; for(;*p&&j<n-2;p++){ if(*p==',')o[j++]=','; o[j++]=*p; } o[j]=0; }
static int make_layer(void){ static char o[65536]; if(!access(img,F_OK))return 0; if(RUN(o,"qemu-img","info","-U","--output=json",(char*)under)){ fprintf(stderr,"%s",o); return -1; } char*p=o,*q=0; while((p=strstr(p,"\"virtual-size\"")))q=p++; if(!q)return -1; char z[32]; snprintf(z,sizeof z,"%llu",strtoull(strchr(q,':')+1,0,10)); char t[PATH_MAX+8]; snprintf(t,sizeof t,"%s.new",img); int r=RUN(o,"qemu-img","create","-q","-u","-f","qcow2","-o","cluster_size=4k","-F","qcow2","-b",(char*)under,t,z); if(r||rename(t,img)){ fprintf(stderr,"nt-fs-disk: %s",o); return -1; } return 0; }
static int start_image(void){
    char lo[2*PATH_MAX+160]="",eu[PATH_MAX+64]; if(under){ if(make_layer())return -1; escp(eu,sizeof eu,under); snprintf(lo,sizeof lo,"driver=qcow2,node-name=u,read-only=on,force-share=on,file.driver=file,file.filename=%s",eu); }     /* a paused VM may still hold the image */
    int f=open(raw,O_CREAT|O_RDWR|O_CLOEXEC,0600); if(f<0)return -1; close(f);
    char b1[PATH_MAX+128],b2[PATH_MAX+128],esc[PATH_MAX]; escp(esc,sizeof esc,img);
    snprintf(b1,sizeof b1,"driver=file,node-name=f,filename=%s,discard=unmap",esc); snprintf(b2,sizeof b2,"type=fuse,id=e,node-name=q,mountpoint=%s,writable=on",raw);
    pid_t me=getpid(); qsd=fork(); if(!qsd){ prctl(PR_SET_PDEATHSIG,SIGTERM); if(getppid()!=me)_exit(1); sigset_t s; sigemptyset(&s); sigprocmask(SIG_SETMASK,&s,0); setpgid(0,0); if(under)execlp("qemu-storage-daemon","qemu-storage-daemon","--blockdev",lo,"--blockdev",b1,"--blockdev","driver=qcow2,node-name=q,file=f,discard=unmap,backing=u","--export",b2,(char*)0); else execlp("qemu-storage-daemon","qemu-storage-daemon","--blockdev",b1,"--blockdev","driver=qcow2,node-name=q,file=f,discard=unmap","--export",b2,(char*)0); _exit(127); }
    for(int i=0;i<500;i++){ int st; if(waitpid(qsd,&st,WNOHANG)==qsd){ qsd=0; if(WIFEXITED(st)&&WEXITSTATUS(st)==127){ fprintf(stderr,"nt-fs-disk: qemu-storage-daemon is not installed\n"); return -1; } fprintf(stderr,"nt-fs-disk: cannot open the image; is Windows running?\n"); return -2; }
        struct stat s; if(!stat(raw,&s)&&s.st_size>0)goto up; usleep(10000); }
    return -1;
up: dfd=open(raw,O_RDWR|O_CLOEXEC); return dfd<0?-1:0; }
static const char*tally;      /* --written: what really went to the SSD (our own writes to the exported disk are not that) */
static void stop_image(void){ struct rusage ru={0}; if(dfd>=0){ fsync(dfd); close(dfd); dfd=-1; } if(qsd>0){ /* it can miss a signal that arrives just before it goes to sleep, so ask again */ for(int i=0;;i++){ if(!(i%20))kill(qsd,i<2000?SIGTERM:SIGKILL); if(wait4(qsd,0,WNOHANG,&ru))break; usleep(i<20?1000:5000); } qsd=0; } char o[512]; RUN(o,"fusermount3","-uzq",raw); unlink(raw); rmdir(dir); if(tally){ FILE*f=fopen(tally,"w"); if(f){ fprintf(f,"%llu\n",(unsigned long long)(logged+(uint64_t)ru.ru_oublock*512)); fclose(f); } } }
/* the Windows volume is the largest NTFS partition */
static int find_partition(void){ uint8_t s[512],e[16384],b[16]; if(pread(dfd,s,512,512)!=512)return -1; int64_t best=0;
    #define TRY(o,l) do{ int64_t O=(o),L=(l); if(L>best&&pread(dfd,b,16,O)==16&&!memcmp(b+3,"NTFS    ",8)){ best=L; poff=O; psize=L; } }while(0)
    if(!memcmp(s,"EFI PART",8)){ uint64_t t; memcpy(&t,s+72,8); if(pread(dfd,e,sizeof e,le64toh(t)*512)!=sizeof e)return -1; for(int i=0;i<128;i++){ uint64_t a,z; memcpy(&a,e+i*128+32,8); memcpy(&z,e+i*128+40,8); a=le64toh(a); z=le64toh(z); if(a&&z>a&&z<(1ull<<50))TRY(a*512,(z-a+1)*512); } }
    else { if(pread(dfd,s,512,0)!=512)return -1; for(int i=0;i<4;i++){ uint32_t a,n; memcpy(&a,s+446+i*16+8,4); memcpy(&n,s+446+i*16+12,4); if(a)TRY((int64_t)le32toh(a)*512,(int64_t)le32toh(n)*512); } TRY(0,1); }
    return best?0:-1; }
/* Device layer for libntfs-3g: the partition inside the exported disk.
 * Changes are grouped. Until a group is complete, blocks that held something before stay untouched on disk and their new versions wait in
 * memory; only space that was free (or a plain overwrite inside one file) is written directly. commit() then stores the waiting blocks in a
 * log next to the image, applies them, and empties the log. Whenever we die, the volume is either as before the group or as after it. */
#define PG 4096
typedef struct { uint64_t no; uint8_t*b; } Pg; static Pg*pg; static size_t pcap,pn; static uint8_t*bm0; static int64_t bmn; static int inplace,direct;
static int64_t lga,lgz;     /* where the Windows log lies, only set with --scratch: blanking all of it would be wasted writing there */
static uint8_t*pfind(uint64_t no){ if(!pn)return 0; for(size_t i=no*0x9E3779B97F4A7C15ull&(pcap-1);pg[i].b;i=(i+1)&(pcap-1))if(pg[i].no==no)return pg[i].b; return 0; }
static void pins(uint64_t no,uint8_t*b){ size_t i=no*0x9E3779B97F4A7C15ull&(pcap-1); while(pg[i].b)i=(i+1)&(pcap-1); pg[i].no=no; pg[i].b=b; }
static uint8_t*padd(uint64_t no){ if((pn+1)*2>pcap){ Pg*o=pg; size_t oc=pcap; pcap=pcap?pcap*2:1024; pg=calloc(pcap,sizeof(Pg)); if(!pg)abort(); for(size_t i=0;i<oc;i++)if(o[i].b)pins(o[i].no,o[i].b); free(o); } uint8_t*b=malloc(PG); if(!b)abort(); pins(no,b); pn++; return b; }
static void pclear(void){ for(size_t i=0;i<pcap;i++)free(pg[i].b); free(pg); pg=0; pcap=pn=0; }
static int wasfree(int64_t o){ if(!bm0||!vol)return 0; int64_t c=o/vol->cluster_size, e=(o+PG-1)/vol->cluster_size; for(;c<=e;c++)if(c/8>=bmn||bm0[c/8]>>(c&7)&1)return 0; return 1; }
static s64 dpos; static int dopen(struct ntfs_device*d,int f){ if((f&O_ACCMODE)==O_RDONLY)NDevSetReadOnly(d); NDevSetOpen(d); return 0; } static int dclose(struct ntfs_device*d){ NDevClearOpen(d); return 0; }
static s64 dseek(struct ntfs_device*d,s64 o,int w){ (void)d; return dpos=w==SEEK_SET?o:w==SEEK_CUR?dpos+o:psize+o; }
static s64 dpr(struct ntfs_device*d,void*b,s64 n,s64 o){ (void)d; s64 r=pread(dfd,b,n,poff+o); if(r>0&&pn)for(uint64_t p=o/PG;p*PG<(uint64_t)(o+r);p++){ uint8_t*x=pfind(p); if(!x)continue; s64 a=(s64)(p*PG)<o?o:(s64)(p*PG),z=(s64)(p*PG)+PG>o+r?o+r:(s64)(p*PG)+PG; memcpy((char*)b+(a-o),x+(a-p*PG),z-a); } return r; }
static s64 dpw(struct ntfs_device*d,const void*b,s64 n,s64 o){ if(NDevReadOnly(d)){ errno=EROFS; return -1; } if(o<0||n>psize-o){ errno=EIO; return -1; } NDevSetDirty(d); if(lgz&&o>=lga&&o+n<=lgz){ s64 i=0; while(i<n&&((const uint8_t*)b)[i]==255)i++; if(i==n)return n; }
    for(s64 k=0;k<n;){ uint64_t p=(o+k)/PG; s64 in=(o+k)%PG,m=PG-in>n-k?n-k:PG-in; uint8_t*x=pfind(p);
        if(!x&&(inplace||wasfree(p*PG))){ s64 e=k+m; while(e<n&&!pfind((o+e)/PG)&&(inplace||wasfree(o+e)))e=e+PG>n?n:e+PG; for(s64 w=k;w<e;){ s64 q=pwrite(dfd,(const char*)b+w,e-w,poff+o+w); if(q<=0)return -1; w+=q; } direct=1; k=e; continue; }
        if(!x){ x=padd(p); if(m<PG&&pread(dfd,x,PG,poff+p*PG)!=PG)return -1; } memcpy(x+in,(const char*)b+k,m); k+=m; }
    return n; }
static s64 drd(struct ntfs_device*d,void*b,s64 n){ s64 r=dpr(d,b,n,dpos); if(r>0)dpos+=r; return r; } static s64 dwr(struct ntfs_device*d,const void*b,s64 n){ s64 r=dpw(d,b,n,dpos); if(r>0)dpos+=r; return r; }
static int dsync(struct ntfs_device*d){ NDevClearDirty(d); return 0; }     /* commit() decides when things become durable */ static int dstat(struct ntfs_device*d,struct stat*s){ (void)d; memset(s,0,sizeof*s); s->st_mode=S_IFREG; s->st_size=psize; return 0; } static int dioctl(struct ntfs_device*d,unsigned long r,void*a){ (void)d;(void)r;(void)a; errno=EOPNOTSUPP; return -1; }
static struct ntfs_device_operations dops={.open=dopen,.close=dclose,.seek=dseek,.read=drd,.write=dwr,.pread=dpr,.pwrite=dpw,.sync=dsync,.stat=dstat,.ioctl=dioctl};
static int mountv(int w){ struct ntfs_device*d=ntfs_device_alloc("image",0,&dops,0); if(!d)return -1; vol=ntfs_device_mount(d,w?(under?NTFS_MNT_RECOVER|NTFS_MNT_IGNORE_HIBERFILE:0):NTFS_MNT_RDONLY); if(!vol){ int e=errno; ntfs_device_free(d); errno=e; return -1; } ntfs_set_ignore_case(vol); ntfs_set_shown_files(vol,TRUE,TRUE,FALSE); if(w)ntfs_open_secure(vol); return 0; }

/* ---- paths and names ---- */
static int to16(const char*s,size_t n,ntfschar*o,int max){ int k=0; const uint8_t*p=(const uint8_t*)s,*e=p+n; while(p<e){ unsigned c=*p++; int m=c<0x80?0:c>=0xF0&&c<0xF5?3:c>=0xE0&&c<0xF0?2:c>=0xC2&&c<0xE0?1:-1; if(m<0||e-p<m)return -1; if(m)c&=0x3f>>m; for(int i=0;i<m;i++){ if((p[0]&0xC0)!=0x80)return -1; c=c<<6|(*p++&0x3f); } if((m==2&&c<0x800)||(m==3&&(c<0x10000||c>0x10FFFF))||k+2>max)return -1; if(c>0xFFFF){ c-=0x10000; o[k++]=cpu_to_le16(0xD800|c>>10); o[k++]=cpu_to_le16(0xDC00|(c&0x3ff)); } else o[k++]=cpu_to_le16(c); } return k; }
static int to8(const ntfschar*s,int n,char*o){ int k=0; for(int i=0;i<n;i++){ unsigned c=le16_to_cpu(s[i]); if(c>=0xD800&&c<0xDC00&&i+1<n&&(le16_to_cpu(s[i+1])&0xFC00)==0xDC00)c=0x10000+((c&0x3ff)<<10|(le16_to_cpu(s[++i])&0x3ff)); if(c<0x80)o[k++]=c; else if(c<0x800){o[k++]=0xC0|c>>6;o[k++]=0x80|(c&63);} else if(c<0x10000){o[k++]=0xE0|c>>12;o[k++]=0x80|(c>>6&63);o[k++]=0x80|(c&63);} else{o[k++]=0xF0|c>>18;o[k++]=0x80|(c>>12&63);o[k++]=0x80|(c>>6&63);o[k++]=0x80|(c&63);} } return k; }
typedef struct { char p[65600]; int npar; const char*nm; ntfschar u[256]; int ul; } P;   /* normalized path without leading slash, split into parent and name */
static uint32_t mk(P*o,const char*s,size_t n){ while(n&&*s=='/')s++,n--; while(n&&s[n-1]=='/')n--; if(n>65535||memchr(s,0,n))return E_NAME; memcpy(o->p,s,n); o->p[n]=0; char*l=strrchr(o->p,'/'); o->npar=l?l-o->p:0; o->nm=l?l+1:o->p; o->ul=0;
    for(char*c=o->p;*c;){ char*e=strchrnul(c,'/'); size_t k=e-c; if(!k||(k==1&&c[0]=='.')||(k==2&&c[0]=='.'&&c[1]=='.'))return E_NAME; for(char*x=c;x<e;x++)if((uint8_t)*x<32||strchr("<>:\"|?*\\",*x))return E_NAME; c=*e?e+1:e; }
    if(!strncmp(o->nm,HID,strlen(HID)))return E_NAME; if(n){ o->ul=to16(o->nm,strlen(o->nm),o->u,255); if(o->ul<=0)return E_NAME; } return 0; }
static int badnew(const P*p){ size_t n=strlen(p->nm); return !n||p->nm[n-1]=='.'||p->nm[n-1]==' '; }
static int guarded(const P*p){ return !strncasecmp(p->p,"windows",7)&&(!p->p[7]||p->p[7]=='/'); }
static u64 refof(ntfs_inode*n){ return MK_MREF(n->mft_no,le16_to_cpu(n->mrec->sequence_number)); }
static ntfs_inode*byref(u64 r){ ntfs_inode*n=ntfs_inode_open(vol,MREF(r)); if(n&&le16_to_cpu(n->mrec->sequence_number)!=MSEQNO(r)){ ntfs_inode_close(n); n=0; errno=ESTALE; } return n; }
static ntfs_inode*walk(const char*s,int n){ ntfs_inode*i=ntfs_inode_open(vol,FILE_root); while(i&&n>0){ const char*e=memchr(s,'/',n); int k=e?e-s:n; ntfschar u[256]; int l=to16(s,k,u,255); u64 m=(u64)-1; if(!(i->mrec->flags&MFT_RECORD_IS_DIRECTORY))errno=ENOTDIR; else if(l>0)m=ntfs_inode_lookup_by_name(i,u,l); else errno=EINVAL; int er=errno; ntfs_inode_close(i); if(m==(u64)-1){ errno=er; return 0; } i=ntfs_inode_open(vol,MREF(m)); s+=k+(e!=0); n-=k+(e!=0); } return i; }
static ntfs_inode*FULL(const P*x){ return walk(x->p,strlen(x->p)); }
static ntfs_inode*PARENT(const P*x){ return walk(x->p,x->npar); }

/* ---- one inode is kept open between reads and writes of the same file ---- */
static struct { u64 ref; ntfs_inode*ni; ntfs_attr*na; int dirty; } hot;
static int cool(void){ int e=0; if(hot.na)ntfs_attr_close(hot.na); if(hot.ni){ if(hot.dirty)ntfs_inode_update_times(hot.ni,NTFS_UPDATE_MCTIME); e=ntfs_inode_close(hot.ni); } memset(&hot,0,sizeof hot); return e; }
static int warm(u64 ref){ if(hot.ni&&hot.ref==ref)return 0; if(cool())return -1; hot.ni=byref(ref); if(!hot.ni)return -1; hot.na=ntfs_attr_open(hot.ni,AT_DATA,AT_UNNAMED,0); if(!hot.na){ int e=errno; cool(); errno=e; return -1; } hot.ref=ref; return 0; }

/* ---- the log: header, page numbers, pages; the checksum covers everything ---- */
typedef struct { char magic[8]; uint64_t sum,n,poff,psize,lfoff; uint8_t lf[2*PG]; } Log;     /* lf: start of the Windows log, which changes every time Windows uses the disk */
static uint64_t lfoff; static u64 grown[1024]; static int ng;
static void grow(u64 r){ if(ng<1024){ for(int i=0;i<ng;i++)if(grown[i]==r)return; grown[ng]=r; } if(ng<=1024)ng++; }
static int grew(u64 r){ if(ng>1024)return 1; for(int i=0;i<ng;i++)if(grown[i]==r)return 1; return 0; }
static uint64_t sum64(uint64_t h,const void*b,size_t n){ const uint8_t*p=b; for(size_t i=0;i+8<=n;i+=8){ uint64_t v; memcpy(&v,p+i,8); h=(h^v)*0x9FB21C651E98DF25ull; h^=h>>32; } return h; }
static int wall(int f,const void*b,size_t n,off_t o){ const char*p=b; while(n){ ssize_t k=pwrite(f,p,n,o); if(k<0&&errno==EINTR)continue; if(k<=0)return -1; p+=k; n-=k; o+=k; } return 0; }
static int rall(int f,void*b,size_t n,off_t o){ char*p=b; while(n){ ssize_t k=pread(f,p,n,o); if(k<0&&errno==EINTR)continue; if(k<=0)return -1; p+=k; n-=k; o+=k; } return 0; }
static int cmp64(const void*a,const void*b){ uint64_t x=((const Pg*)a)->no,y=((const Pg*)b)->no; return x<y?-1:x>y; }
static int apply(const uint64_t*no,const uint8_t*d,size_t n){ for(size_t i=0;i<n;){ size_t j=i+1; while(j<n&&no[j]==no[j-1]+1)j++; if(wall(dfd,d+i*PG,(j-i)*PG,poff+no[i]*PG))return -1; i=j; } return fsync(dfd); }
static int commit(void){ if(!pn){ int e=direct?fsync(dfd):0; if(!e)direct=0; return e; }
    if(direct&&fsync(dfd))return -1; size_t hl=(sizeof(Log)+7)&~7ul,tot=hl+pn*8+pn*PG,k=0; uint8_t*b=calloc(1,tot); Pg*v=malloc(pn*sizeof(Pg)); if(!b||!v){ free(b); free(v); errno=ENOMEM; return -1; } for(size_t i=0;i<pcap;i++)if(pg[i].b)v[k++]=pg[i]; qsort(v,k,sizeof(Pg),cmp64);
    Log*l=(void*)b; memcpy(l->magic,"NTFSDSK1",8); l->n=pn; l->poff=poff; l->psize=psize; l->lfoff=lfoff; uint64_t*no=(void*)(b+hl); uint8_t*d=b+hl+pn*8; for(size_t i=0;i<k;i++){ no[i]=v[i].no; memcpy(d+i*PG,v[i].b,PG); } free(v); int r=rall(dfd,l->lf,sizeof l->lf,lfoff); l->sum=sum64(1,b+16,tot-16);
    int f=r?-1:open(logp,O_CREAT|O_RDWR|O_CLOEXEC,0600); static int made; if(f<0){ free(b); return -1; } r=ftruncate(f,0)||wall(f,b,tot,0)||fdatasync(f); __atomic_add_fetch(&logged,tot,__ATOMIC_RELAXED); if(!r&&!made){ char t[sizeof logp]; strcpy(t,logp); *strrchr(t,'/')=0; int df=open(t[0]?t:"/",O_RDONLY|O_DIRECTORY|O_CLOEXEC); r=df<0||fsync(df); if(df>=0)close(df); made=!r; }
    if(getenv("NTFSDISK_DIE_IN_APPLY")&&!r){ apply(no,d,pn/2); _exit(77); }
    if(!r)r=apply(no,d,pn)||ftruncate(f,0)||fdatasync(f); int e=errno; close(f); free(b); if(!r){ pclear(); direct=0; } errno=e; return r?-1:0; }
/* finish a commit that was cut short */
static int replay(void){ int f=open(logp,O_RDWR|O_CLOEXEC); if(f<0)return errno==ENOENT?0:-1; struct stat s; fstat(f,&s); size_t hl=(sizeof(Log)+7)&~7ul; int r=0; uint8_t*b=0; const char*say=0; if(!s.st_size)goto done; if((size_t)s.st_size<hl||!(b=malloc(s.st_size))||rall(f,b,s.st_size,0)){ say="an unfinished change was dropped"; goto done; } Log*l=(void*)b;
    if(memcmp(l->magic,"NTFSDSK1",8)||l->n>(size_t)s.st_size/PG||hl+l->n*8+l->n*PG!=(size_t)s.st_size||sum64(1,b+16,s.st_size-16)!=l->sum||l->poff!=(uint64_t)poff||l->psize!=(uint64_t)psize)say="an unfinished change was dropped"; else { uint8_t c[2*PG]; if(rall(dfd,c,sizeof c,l->lfoff))r=-1; else if(memcmp(c,l->lf,sizeof c))say="Windows used the disk after an interrupted change; the rest of that change was dropped"; else { uint64_t*no=(void*)(b+hl); for(size_t i=0;i<l->n;i++)if(no[i]>=(uint64_t)psize/PG)r=-1; if(!r)r=apply(no,b+hl+l->n*8,l->n); say="finished an interrupted change"; } }
done: if(say)fprintf(stderr,"nt-fs-disk: %s\n",r?"recovery failed":say); free(b); close(f); if(!r&&unlink(logp))r=-1; return r; }
static int loadbm(void){ if(!bm0){ bmn=(vol->nr_clusters+7)/8; bm0=malloc(bmn); if(!bm0)return -1; } if(ntfs_attr_pread(vol->lcnbmp_na,0,bmn,bm0)!=bmn){ free(bm0); bm0=0; return -1; } return 0; }
static int checkpoint(void){ if(!intx)return 0; int e=cool(); e|=ntfs_inode_sync(vol->lcnbmp_ni); e|=ntfs_inode_sync(vol->mft_ni); if(vol->secure_ni)e|=ntfs_inode_sync(vol->secure_ni); if(!e)e=commit(); if(e){ fprintf(stderr,"nt-fs-disk: could not save: %s\n",strerror(errno)); return -1; } loadbm(); ng=0; intx=0; return 0; }
static void sweep(void);
static void rofail(const char*why){ fprintf(stderr,"nt-fs-disk: read only: %s\n",why); whyro=E_PROTECT; pclear(); direct=0; intx=0; if(mountv(0)){ fprintf(stderr,"nt-fs-disk: lost the volume\n"); _exit(1); } }
static uint32_t need_rw(void){ if(whyro)return whyro; if(!intx){ intx=1; txstart=now(); } if(rw)return 0; cool();
    ntfs_inode*n=ntfs_inode_open(vol,FILE_LogFile); ntfs_attr*a=n?ntfs_attr_open(n,AT_DATA,AT_UNNAMED,0):0; runlist_element*l=a?ntfs_attr_find_vcn(a,0):0; lfoff=l&&l->lcn>0?poff+l->lcn*vol->cluster_size:0; if(under&&lfoff){ lga=l->lcn*vol->cluster_size; lgz=lga+l->length*vol->cluster_size; static char ff[16384]; memset(ff,255,sizeof ff); if(pwrite(dfd,ff,sizeof ff,lfoff)!=sizeof ff)lfoff=0; }     /* in the layer only: forget what Windows had not finished */ if(a)ntfs_attr_close(a); if(n)ntfs_inode_close(n);
    ntfs_umount(vol,FALSE); vol=0; if(!lfoff){ rofail("cannot find the Windows log"); return whyro; }
    if(mountv(1)){ int e=errno; rofail(e==EPERM?"Windows was not shut down cleanly, is hibernated or uses fast startup":e==EOPNOTSUPP?"Windows was not shut down cleanly":strerror(e)); return whyro; }
    if(!under&&vol->flags&VOLUME_IS_DIRTY){ ntfs_umount(vol,FALSE); vol=0; rofail("Windows marked the volume for checking"); return whyro; }
    if(loadbm())return E_NOMEM; rw=1; sweep(); return 0; }

/* was Windows shut down properly? asked without writing anything */
static int clean(void){ if(vol->flags&VOLUME_IS_DIRTY||ntfs_volume_check_hiberfile(vol,0))return 0; int ok=0; ntfs_inode*n=ntfs_inode_open(vol,FILE_LogFile); ntfs_attr*a=n?ntfs_attr_open(n,AT_DATA,AT_UNNAMED,0):0; RESTART_PAGE_HEADER*rp=0; if(a)ok=ntfs_check_logfile(a,&rp)&&ntfs_is_logfile_clean(a,rp); free(rp); if(a)ntfs_attr_close(a); if(n)ntfs_inode_close(n); return ok; }

/* ---- attributes ---- */
static uint32_t tagof(ntfs_inode*n){ uint32_t t=0; if(n->flags&FILE_ATTR_REPARSE_POINT){ s64 z; uint32_t*b=ntfs_attr_readall(n,AT_REPARSE_POINT,AT_UNNAMED,0,&z); if(b){ if(z>=8)t=le32toh(*b); free(b); } } return t; }
static int isdir(ntfs_inode*n){ return !!(n->mrec->flags&MFT_RECORD_IS_DIRECTORY); }
static void attrs(ntfs_inode*n,BfsAttr*a){ memset(a,0,sizeof*a); uint32_t t=tagof(n); a->ino=refof(n); a->tag=t==TAG_WOF?0:t; a->attr=(le32_to_cpu(n->flags)&0xffff&~0x10u)|(isdir(n)?0x10:0); if(t==TAG_WOF)a->attr&=~0x400u; a->size=isdir(n)?0:n->data_size; a->alloc=n->allocated_size;
    a->atime=sle64_to_cpu(n->last_access_time); a->mtime=sle64_to_cpu(n->last_data_change_time); a->ctime=sle64_to_cpu(n->last_mft_change_time); a->btime=sle64_to_cpu(n->creation_time);
    ntfs_attr_search_ctx*c=ntfs_attr_get_search_ctx(n,0); if(c){ while(!ntfs_attr_lookup(AT_FILE_NAME,AT_UNNAMED,0,CASE_SENSITIVE,0,0,0,c)){ FILE_NAME_ATTR*f=(void*)((char*)c->attr+le16_to_cpu(c->attr->value_offset)); if(f->file_name_type!=FILE_NAME_DOS)a->nlink++; } ntfs_attr_put_search_ctx(c); } if(!a->nlink)a->nlink=1; }

/* ---- files Windows compressed with "compact /exe": the plain stream is empty holes, the data sits in a second stream ---- */
typedef struct { uint64_t ref,size; uint32_t C,n; int alg; uint64_t*off; uint8_t*in,*out; int64_t have; } Wof;
static ntfschar wofn[]={'W','o','f','C','o','m','p','r','e','s','s','e','d','D','a','t','a'};
static void wfree(Wof*w){ if(w){ free(w->off); free(w->in); free(w->out); free(w); } }
static Wof*wopen(ntfs_inode*n){ s64 z; uint32_t*b=ntfs_attr_readall(n,AT_REPARSE_POINT,AT_UNNAMED,0,&z); if(!b)return 0; uint32_t prov=z>=24?le32toh(b[3]):0,alg=z>=24?le32toh(b[5]):9; free(b); if(prov!=2||alg>3){ errno=EOPNOTSUPP; return 0; }
    Wof*w=calloc(1,sizeof*w); w->ref=refof(n); w->size=n->data_size; w->alg=alg; w->C=(uint32_t[]){4096,32768,8192,16384}[alg]; w->have=-1; if(w->size>>44){ wfree(w); errno=EFBIG; return 0; } w->n=(w->size+w->C-1)/w->C; ntfs_attr*a=ntfs_attr_open(n,AT_DATA,wofn,17); if(!a){ wfree(w); return 0; }
    int k=w->size>>32?8:4; uint64_t tl=w->n?(uint64_t)(w->n-1)*k:0; w->off=calloc(w->n+1,8); w->in=malloc(w->C); w->out=malloc(w->C); uint8_t*t=malloc(tl+1); int ok=w->off&&w->in&&w->out&&t&&(s64)tl<=a->data_size&&(!tl||ntfs_attr_pread(a,0,tl,t)==(s64)tl);
    if(ok){ w->off[0]=tl; for(uint32_t i=1;i<w->n;i++){ uint64_t v=0; memcpy(&v,t+(uint64_t)(i-1)*k,k); w->off[i]=tl+le64toh(v); } w->off[w->n]=a->data_size; for(uint32_t i=0;i<w->n;i++)if(w->off[i+1]<w->off[i]||w->off[i+1]-w->off[i]>w->C)ok=0; }
    free(t); ntfs_attr_close(a); if(!ok){ wfree(w); errno=EIO; return 0; } return w; }
static int64_t wread(Wof*w,ntfs_inode*n,char*o,uint64_t len,uint64_t at){ if(at>=w->size)return 0; if(len>w->size-at)len=w->size-at; ntfs_attr*a=ntfs_attr_open(n,AT_DATA,wofn,17); if(!a)return -1; uint64_t d=0;
    while(d<len){ uint32_t i=(at+d)/w->C,x=(at+d)%w->C; uint32_t pl=i+1<w->n?w->C:w->size-(uint64_t)i*w->C,cl=w->off[i+1]-w->off[i]; if(w->have!=i){ w->have=-1; if(ntfs_attr_pread(a,w->off[i],cl,w->in)!=cl)goto bad; if(cl==pl)memcpy(w->out,w->in,pl); else if(w->alg==1?lzx(w->in,cl,w->out,pl):xpress(w->in,cl,w->out,pl))goto bad; w->have=i; }
        uint32_t m=pl-x; if(m>len-d)m=len-d; memcpy(o+d,w->out+x,m); d+=m; }
    ntfs_attr_close(a); return d;
bad: ntfs_attr_close(a); errno=EIO; return -1; }
/* contents we cannot produce must be refused, never served as zeros */
static uint32_t readable(ntfs_inode*n){ uint32_t t=tagof(n); if(n->flags&FILE_ATTR_ENCRYPTED)return E_ACCESS; if(t&&t!=TAG_WOF&&!TAG_LINK(t)&&n->data_size)return E_ACCESS; return 0; }
/* before writing into a compressed file, store it plainly */
static uint32_t plainify(ntfs_inode*n){ uint32_t t=tagof(n),e=0; int lz=0; ntfs_attr*a=ntfs_attr_open(n,AT_DATA,AT_UNNAMED,0); if(!a)return we(); lz=(a->data_flags&ATTR_COMPRESSION_MASK)!=0; if(!lz&&t!=TAG_WOF){ ntfs_attr_close(a); return 0; }
    uint64_t sz=a->data_size; Wof*w=t==TAG_WOF?wopen(n):0; int m=memfd_create("plain",MFD_CLOEXEC); char*b=malloc(1<<20); if((t==TAG_WOF&&!w)||m<0||!b){ e=we(); goto out; }
    for(uint64_t o=0;o<sz;){ int64_t k=sz-o>1<<20?1<<20:sz-o; k=w?wread(w,n,b,k,o):ntfs_attr_pread(a,o,k,b); if(k<=0||pwrite(m,b,k,o)!=k){ e=k<=0?E_IO:we(); goto out; } o+=k; }
    if(ntfs_attr_rm(a)){ e=we(); goto out; } ntfs_attr_close(a); a=0; if(w){ if(ntfs_remove_ntfs_reparse_data(n)||ntfs_attr_remove(n,AT_DATA,wofn,17)){ e=we(); goto out; } }
    n->flags&=~(FILE_ATTR_COMPRESSED|FILE_ATTR_SPARSE_FILE); NInoFileNameSetDirty(n); ntfs_inode_mark_dirty(n); if(ntfs_attr_add(n,AT_DATA,AT_UNNAMED,0,0,0)){ e=we(); goto out; } a=ntfs_attr_open(n,AT_DATA,AT_UNNAMED,0); if(!a){ e=we(); goto out; }
    for(uint64_t o=0;o<sz;){ int64_t k=pread(m,b,1<<20,o); if(k<=0||ntfs_attr_pwrite(a,o,k,b)!=k){ e=we(); goto out; } o+=k; }
out: if(a)ntfs_attr_close(a); wfree(w); if(m>=0)close(m); free(b); return e; }

/* ---- handles ---- */
#define NH 65536
typedef struct { int used; uint32_t gen; u64 ref; uint32_t fl; Wof*w; char*buf; size_t len,pos; } H; static H ht[NH]; static int hnext; static uint64_t session,instance;
static H*hget(uint64_t id){ uint32_t k=(uint32_t)id-1; return k<NH&&ht[k].used&&ht[k].gen==(uint32_t)(id>>32)?&ht[k]:0; }
static uint64_t hput(H**o){ for(int i=0;i<NH;i++){ int k=(hnext+i)%NH; if(!ht[k].used){ uint32_t g=ht[k].gen+1; memset(&ht[k],0,sizeof(H)); ht[k].used=1; ht[k].gen=g; hnext=k+1; *o=&ht[k]; return (uint64_t)g<<32|(k+1); } } return 0; }
static int isopen(u64 ref){ for(int i=0;i<NH;i++)if(ht[i].used&&ht[i].ref==ref&&!ht[i].buf)return 1; return 0; }
static int hidname(u64 ref,ntfschar*u,char*s){ int n=sprintf(s,HID "%llx",(unsigned long long)ref); return to16(s,n,u,255); }
static int rmname(const char*path,int npar,const ntfschar*u,int ul){ cool(); ntfs_inode*d=walk(path,npar); if(!d)return -1; u64 m=ntfs_inode_lookup_by_name(d,u,ul); ntfs_inode*n=m==(u64)-1?0:ntfs_inode_open(vol,MREF(m)); if(!n){ int e=errno; ntfs_inode_close(d); errno=e; return -1; } ntfs_inode_update_times(d,NTFS_UPDATE_MCTIME); (void)path; return ntfs_delete(vol,0,n,d,u,ul); }   /* ntfs_delete closes both */
static int addname(u64 ref,const char*par,int npar,const ntfschar*u,int ul){ ntfs_inode*d=walk(par,npar); if(!d)return -1; if(refof(d)==ref){ ntfs_inode_close(d); errno=EINVAL; return -1; } ntfs_inode*n=byref(ref); if(!n){ int e=errno; ntfs_inode_close(d); errno=e; return -1; } int r=ntfs_link(n,d,u,ul),e=errno; if(!r){ ntfs_inode_update_times(d,NTFS_UPDATE_MCTIME); ntfs_inode_update_times(n,NTFS_UPDATE_CTIME); } /* the folder first: closing the file looks its names up on disk */ if(ntfs_inode_close(d)&&!r){ r=-1; e=errno; } if(ntfs_inode_close(n)&&!r){ r=-1; e=errno; } errno=e; return r; }
static void hdrop(H*h){ u64 r=h->ref; int dirh=h->buf!=0; wfree(h->w); free(h->buf); h->used=0; h->w=0; h->buf=0; if(dirh||isopen(r)||!rw)return; ntfschar u[64]; char s[64]; int l=hidname(r,u,s); cool(); ntfs_inode*d=ntfs_inode_open(vol,FILE_root); u64 m=d?ntfs_inode_lookup_by_name(d,u,l):(u64)-1; if(d)ntfs_inode_close(d); if(m!=(u64)-1&&!need_rw())rmname(s,0,u,l); }
typedef struct { struct { u64 ref; int l; char n[1024]; }*v; int n,cap,root,hid; } L;
static int fill(void*x,const ntfschar*nm,const int l,const int ty,const s64 pos,const MFT_REF m,const unsigned dt){ (void)pos;(void)dt; L*o=x; if(ty==FILE_NAME_DOS)return 0; if(l==1&&nm[0]==cpu_to_le16('.'))return 0; if(l==2&&nm[0]==cpu_to_le16('.')&&nm[1]==cpu_to_le16('.'))return 0; if(MREF(m)<FILE_first_user)return 0;
    if(o->n==o->cap){ o->cap=o->cap*2+64; o->v=realloc(o->v,o->cap*sizeof*o->v); if(!o->v)return -1; } char*s=o->v[o->n].n; int k=to8(nm,l,s); s[k]=0; if(o->root&&(!strncmp(s,HID,strlen(HID)))!=o->hid)return 0; o->v[o->n].ref=m; o->v[o->n++].l=k; return 0; }
static int listdir(ntfs_inode*d,L*l){ s64 p=0; l->root=d->mft_no==FILE_root; NVolSetCaseSensitive(vol); int r=ntfs_readdir(d,&p,l,fill); NVolClearCaseSensitive(vol); return r; }     /* otherwise names come back in lower case */
/* files that were deleted while still open, then orphaned */
static void sweep(void){ L l={.hid=1}; ntfs_inode*d=ntfs_inode_open(vol,FILE_root); if(!d)return; listdir(d,&l); ntfs_inode_close(d); for(int i=0;i<l.n;i++){ ntfschar u[256]; int k=to16(l.v[i].n,l.v[i].l,u,255); unsigned long long r=0; sscanf(l.v[i].n+strlen(HID),"%llx",&r); if(!isopen(r))rmname(l.v[i].n,0,u,k); } free(l.v); }
static uint32_t unlink_(P*p,int dir_){ ntfs_inode*n=FULL(p); if(!n)return we(); BfsAttr a; attrs(n,&a); int d=isdir(n)&&!TAG_LINK(a.tag); uint32_t e=0; if(dir_&&!d)e=E_NOTDIR; else if(!dir_&&d)e=E_ISDIR; else if(d&&ntfs_check_empty_dir(n))e=errno==ENOTEMPTY?E_NOTEMPTY:we(); ntfs_inode_close(n); if(e)return e;
    if(!d&&a.nlink==1&&isopen(a.ino)){ ntfschar u[64]; char s[64]; int l=hidname(a.ino,u,s); if(addname(a.ino,"",0,u,l))return we(); }
    return rmname(p->p,p->npar,p->u,p->ul)?we():0; }
static uint32_t rename_(P*a,P*b,int norep){ size_t al=strlen(a->p); if(!al||!strlen(b->p))return E_ACCESS; if(!strncasecmp(a->p,b->p,al)&&b->p[al]=='/')return E_PARAM; ntfs_inode*n=FULL(a); if(!n)return we(); BfsAttr s,t; attrs(n,&s); int sd=isdir(n)&&!TAG_LINK(s.tag); ntfs_inode_close(n); ntfs_inode*m=FULL(b); int have=m!=0,same=0,td=0; if(m){ attrs(m,&t); td=isdir(m)&&!TAG_LINK(t.tag); same=s.ino==t.ino; ntfs_inode_close(m); }
    if(same&&!strcmp(a->p,b->p))return 0; if(have&&norep&&!same)return E_EXISTS; ntfschar u[64]; char h[64]; int l=hidname(s.ino^1ull<<47,u,h); uint32_t e;
    if(same&&a->npar==b->npar&&!strncasecmp(a->p,b->p,al)&&strlen(b->p)==al){   /* only the capitals change: go through a temporary name */
        if(addname(s.ino,"",0,u,l)||rmname(a->p,a->npar,a->u,a->ul)||addname(s.ino,b->p,b->npar,b->u,b->ul)||rmname(h,0,u,l))return we(); return 0; }
    if(same)return unlink_(a,0); if(have){ if(td&&!sd)return E_ISDIR; if(sd&&!td)return E_NOTDIR; if((e=unlink_(b,td)))return e; }
    if(addname(s.ino,b->p,b->npar,b->u,b->ul)||rmname(a->p,a->npar,a->u,a->ul))return we(); return 0; }
static uint32_t create(P*p,mode_t ty,ntfs_inode**o){ if(badnew(p))return E_NAME; ntfs_inode*d=PARENT(p); if(!d)return errno==ENOENT?E_PATH:we(); struct SECURITY_CONTEXT sc; static struct PERMISSIONS_CACHE*pc; memset(&sc,0,sizeof sc); sc.vol=vol; sc.pseccache=&pc; le32 id=ntfs_inherited_id(&sc,d,S_ISDIR(ty)); ntfs_inode*n=ntfs_create(d,id,p->u,p->ul,ty); uint32_t e=n?0:we(); if(n)ntfs_inode_update_times(d,NTFS_UPDATE_MCTIME); if(n&&!S_ISDIR(ty)){ n->flags|=FILE_ATTR_ARCHIVE; NInoFileNameSetDirty(n); } 
    if(!n){ ntfs_inode_close(d); return e; } if(ntfs_inode_close_in_dir(n,d))e=we(); if(ntfs_inode_close(d)&&!e)e=we(); if(e)return e; *o=FULL(p); return *o?0:we(); }

/* ---- requests ---- */
typedef struct { BfsReq q; BfsRep r; char*in,*out; P a,b; } C;
static uint32_t doit(C*c){
    BfsReq*q=&c->q; uint32_t e; ntfs_inode*n; H*h=0; int wr=0,path=0; if(q->n1>q->len)return E_PARAM;
    switch(q->op){ case OP_MKDIR:case OP_UNLINK:case OP_RMDIR:case OP_RENAME:case OP_UTIMENS:case OP_READONLY:case OP_SYMLINK:case OP_LINK:case OP_TRUNC:wr=1; case OP_GETATTR:case OP_READLINK:path=1;break; case OP_READDIR:path=!q->h;break; case OP_OPEN:path=1;wr=!!(q->flags&~BO_READ);break; case OP_WRITE:case OP_APPEND:case OP_FTRUNC:case OP_RESERVE:wr=2; }
    if(path){ if((e=mk(&c->a,c->in,q->n1)))return e; if(wr&&q->op!=OP_LINK&&guarded(&c->a))return E_PROTECT; }
    if(q->op==OP_RENAME||q->op==OP_LINK){ if((e=mk(&c->b,c->in+q->n1,q->len-q->n1)))return e; if(guarded(&c->b))return E_PROTECT; if(badnew(&c->b))return E_NAME; }
    if(q->op==OP_FGETATTR||q->op==OP_CLOSE||q->op==OP_READ||q->op==OP_FSYNC||wr==2||(q->op==OP_READDIR&&q->h))if(!(h=hget(q->h)))return E_HANDLE;
    if(wr==2&&!(h->fl&BO_WRITE))return E_ACCESS; if(wr&&(e=need_rw()))return e; if(!(q->op==OP_READ||q->op==OP_WRITE||q->op==OP_APPEND)&&cool())return we();
    switch(q->op){
    case OP_GETATTR: if(!(n=FULL(&c->a)))return we(); attrs(n,(void*)c->out); ntfs_inode_close(n); c->r.len=sizeof(BfsAttr); return 0;
    case OP_FGETATTR: if(!(n=byref(h->ref)))return we(); attrs(n,(void*)c->out); ntfs_inode_close(n); c->r.len=sizeof(BfsAttr); return 0;
    case OP_READDIR: { uint64_t id=q->h; if(!h){ if(!(n=FULL(&c->a)))return we(); if(!isdir(n)){ ntfs_inode_close(n); return E_NOTDIR; } L l={0}; int r=listdir(n,&l); e=r?we():0; ntfs_inode_close(n); if(e){ free(l.v); return e; } if(!(id=hput(&h))){ free(l.v); return E_MANY; } size_t cap=1; for(int i=0;i<l.n;i++)cap+=sizeof(BfsDirent)+l.v[i].l; h->buf=malloc(cap);
            for(int i=0;i<l.n;i++){ ntfs_inode*x=ntfs_inode_open(vol,MREF(l.v[i].ref)); if(!x)continue; BfsDirent d; attrs(x,&d.st); ntfs_inode_close(x); d.nlen=l.v[i].l; memcpy(h->buf+h->len,&d,sizeof d); memcpy(h->buf+h->len+sizeof d,l.v[i].n,d.nlen); h->len+=sizeof d+d.nlen; } free(l.v); }
        if(!h->buf)return E_HANDLE; size_t k=0; while(h->pos+k<h->len){ BfsDirent d; memcpy(&d,h->buf+h->pos+k,sizeof d); if(k+sizeof d+d.nlen>BFS_IO)break; k+=sizeof d+d.nlen; } memcpy(c->out,h->buf+h->pos,k); h->pos+=k; c->r.len=k; c->r.a=id; if(h->pos>=h->len){ hdrop(h); c->r.a=0; } return 0; }
    case OP_OPEN: { n=FULL(&c->a); int made=0; if(!n){ if(errno!=ENOENT||!(q->flags&BO_CREATE))return we(); if((e=create(&c->a,S_IFREG,&n)))return e; made=1; if(q->flags&BO_READONLY){ n->flags|=FILE_ATTR_READONLY; NInoFileNameSetDirty(n); ntfs_inode_mark_dirty(n); } } else if(q->flags&BO_EXCL){ ntfs_inode_close(n); return E_EXISTS; }
        uint32_t t=tagof(n); if(isdir(n)&&!TAG_LINK(t))e=E_ISDIR; else if(!(e=readable(n))&&(q->flags&BO_WRITE)&&!made){ if(n->flags&FILE_ATTR_READONLY)e=E_ACCESS; else if(!(q->flags&BO_TRUNC)||t==TAG_WOF||(n->flags&FILE_ATTR_COMPRESSED))e=plainify(n); if(!e&&(q->flags&BO_TRUNC)){ grow(refof(n)); ntfs_attr*a=ntfs_attr_open(n,AT_DATA,AT_UNNAMED,0); if(!a||ntfs_attr_truncate(a,0))e=we(); if(a)ntfs_attr_close(a); ntfs_inode_update_times(n,NTFS_UPDATE_MCTIME); } }
        Wof*w=0; if(!e&&tagof(n)==TAG_WOF&&!(w=wopen(n)))e=we(); u64 ref=refof(n); if(ntfs_inode_close(n)&&!e)e=we(); if(e){ wfree(w); return e; } if(!(c->r.a=hput(&h))){ wfree(w); return E_MANY; } h->ref=ref; h->fl=q->flags; h->w=w; memcpy(c->out,&ref,8); c->r.len=8; return 0; }
    case OP_CLOSE: hdrop(h); return 0;
    case OP_READ: { if(q->b>BFS_IO)return E_PARAM; if(warm(h->ref))return we(); if(h->w&&!(hot.ni->flags&FILE_ATTR_REPARSE_POINT)){ wfree(h->w); h->w=0; } int64_t k; if(h->w)k=wread(h->w,hot.ni,c->out,q->b,q->a); else k=q->a>=(uint64_t)hot.na->data_size?0:ntfs_attr_pread(hot.na,q->a,q->b,c->out); if(k<0)return we(); c->r.len=k; return 0; }
    case OP_WRITE:case OP_APPEND: { if(warm(h->ref))return we(); s64 o=q->op==OP_APPEND?hot.na->data_size:(s64)q->a; if(o<0)return E_PARAM; if(o>hot.na->data_size+(16<<20)&&ntfs_attr_truncate(hot.na,o))return we(); hot.dirty=1; s64 al=hot.na->allocated_size; inplace=NAttrNonResident(hot.na)&&!(hot.na->data_flags&(ATTR_COMPRESSION_MASK|ATTR_IS_SPARSE))&&o+q->len<=hot.na->initialized_size&&!grew(h->ref);     /* rewriting a file in place moves no metadata */
        s64 k=q->len?ntfs_attr_pwrite(hot.na,o,q->len,c->in):0; inplace=0; if(hot.na->allocated_size!=al||(hot.na->data_flags&ATTR_IS_SPARSE))grow(h->ref); if(k<0||(!k&&q->len))return we(); c->r.a=k; return 0; }
    case OP_TRUNC:case OP_FTRUNC:case OP_RESERVE: { if((s64)q->a<0)return E_PARAM; if(!(n=h?byref(h->ref):FULL(&c->a)))return we(); e=0; if(isdir(n))e=E_ISDIR; else if(!h&&(n->flags&FILE_ATTR_READONLY))e=E_ACCESS; else if(!(e=readable(n)))e=plainify(n); ntfs_attr*a=e?0:ntfs_attr_open(n,AT_DATA,AT_UNNAMED,0); if(!e&&!a)e=we();
        if(!e){ int r=0; grow(refof(n)); if(q->op!=OP_RESERVE)r=ntfs_attr_truncate(a,q->a); else if(!q->flags&&(s64)q->a>a->data_size)r=ntfs_attr_truncate_solid(a,q->a); if(r)e=we(); } if(a)ntfs_attr_close(a); if(!e)ntfs_inode_update_times(n,NTFS_UPDATE_MCTIME); if(ntfs_inode_close(n)&&!e)e=we(); return e; }
    case OP_FSYNC: case OP_SYNC: return checkpoint()?E_IO:0;
    case OP_MKDIR: if((e=create(&c->a,S_IFDIR,&n)))return e; ntfs_inode_close(n); return 0;
    case OP_UNLINK: return unlink_(&c->a,0); case OP_RMDIR: return c->a.p[0]?unlink_(&c->a,1):E_ACCESS;
    case OP_RENAME: return rename_(&c->a,&c->b,q->flags);
    case OP_LINK: { if(!(n=FULL(&c->a)))return we(); u64 r=refof(n); int d=isdir(n); ntfs_inode_close(n); if(d)return E_ACCESS; if((n=FULL(&c->b))){ ntfs_inode_close(n); return E_EXISTS; } return addname(r,c->b.p,c->b.npar,c->b.u,c->b.ul)?we():0; }
    case OP_UTIMENS: if(!(n=FULL(&c->a)))return we(); ntfs_inode_update_times(n,NTFS_UPDATE_CTIME); if(q->a)n->last_access_time=cpu_to_sle64(q->a); if(q->b)n->last_data_change_time=cpu_to_sle64(q->b); NInoFileNameSetDirty(n); ntfs_inode_mark_dirty(n); return ntfs_inode_close(n)?we():0;
    case OP_READONLY: if(!(n=FULL(&c->a)))return we(); if(!isdir(n)){ if(q->flags)n->flags|=FILE_ATTR_READONLY; else n->flags&=~FILE_ATTR_READONLY; NInoFileNameSetDirty(n); ntfs_inode_mark_dirty(n); } return ntfs_inode_close(n)?we():0;
    case OP_STATFS: { ntfs_volume_get_free_space(vol); uint64_t v[2]={(uint64_t)vol->nr_clusters*vol->cluster_size,(uint64_t)vol->free_clusters*vol->cluster_size}; memcpy(c->out,v,16); c->r.len=16; return 0; }
    case OP_READLINK: { if(!(n=FULL(&c->a)))return we(); uint32_t t=tagof(n); s64 z=0; uint8_t*b=TAG_LINK(t)?ntfs_attr_readall(n,AT_REPARSE_POINT,AT_UNNAMED,0,&z):0; ntfs_inode_close(n); if(!b)return E_NOTLINK; uint32_t hd=t==0xA000000C?20:16; e=E_NOTLINK; if(z>=hd){ uint16_t so,sl; memcpy(&so,b+8,2); memcpy(&sl,b+10,2); if(hd+le16toh(so)+le16toh(sl)<=z&&!(so&1)){ c->r.a=t==0xA000000C&&(b[16]&1); c->r.len=to8((ntfschar*)(b+hd+le16toh(so)),le16toh(sl)/2,c->out); e=0; } } free(b); return e; }
    case OP_SYMLINK: { static ntfschar u[16000]; int l=to16(c->in+q->n1,q->len-q->n1,u,8000); if(l<=0)return E_NAME; char tp[65600]; const char*s=c->in+q->n1; size_t sl=q->len-q->n1; int abs_=sl>=3&&s[1]==':'; int k=abs_?0:c->a.npar; memcpy(tp,c->a.p,k); if(abs_){ s+=2; sl-=2; } if(sl>30000)return E_NAME;
        char tmp[30001]; memcpy(tmp,s,sl); tmp[sl]=0; int ok=1; for(char*sv,*w=strtok_r(tmp,"/\\",&sv);w;w=strtok_r(0,"/\\",&sv)){ if(!strcmp(w,"."))continue; if(!strcmp(w,"..")){ if(!k){ ok=0; break; } while(k&&tp[k-1]!='/')k--; if(k)k--; } else { if(k)tp[k++]='/'; size_t wl=strlen(w); memcpy(tp+k,w,wl); k+=wl; } }
        int d=0; if(ok&&(n=walk(tp,k))){ d=isdir(n); ntfs_inode_close(n); } if((n=FULL(&c->a))){ ntfs_inode_close(n); return E_EXISTS; } for(int i=0;i<l;i++)if(u[i]==cpu_to_le16('/'))u[i]=cpu_to_le16('\\');
        int px=abs_?4:0; size_t sub=(l+px)*2,pr=l*2,tot=20+sub+pr; if(tot>16000)return E_NAME; uint8_t*b=calloc(1,tot); uint32_t tg=htole32(0xA000000C),fg=htole32(abs_?0:1); uint16_t f[6]={htole16(tot-8),0,0,htole16(sub),htole16(sub),htole16(pr)}; memcpy(b,&tg,4); memcpy(b+4,f,12); memcpy(b+16,&fg,4); ntfschar pre[4]={cpu_to_le16('\\'),cpu_to_le16('?'),cpu_to_le16('?'),cpu_to_le16('\\')}; if(px)memcpy(b+20,pre,8); memcpy(b+20+px*2,u,l*2); memcpy(b+20+sub,u,l*2);
        if((e=create(&c->a,d?S_IFDIR:S_IFREG,&n))){ free(b); return e; } if(ntfs_set_ntfs_reparse_data(n,(char*)b,tot,0))e=we(); free(b); if(ntfs_inode_close(n)&&!e)e=we(); if(e)rmname(c->a.p,c->a.npar,c->a.u,c->a.ul); return e; }
    }
    return E_FUNC; }

/* ---- connections to nt-fs-host ---- */
static char target[PATH_MAX],token[64]; static int isunix; static volatile int quit;
static int rx(int s,void*b,size_t n){ char*p=b; while(n){ ssize_t k=recv(s,p,n,0); if(k<0&&errno==EINTR)continue; if(k<=0)return 0; p+=k; n-=k; } return 1; }
static int tx(int s,const void*b,size_t n){ const char*p=b; while(n){ ssize_t k=send(s,p,n,MSG_NOSIGNAL); if(k<0&&errno==EINTR)continue; if(k<=0)return 0; p+=k; n-=k; } return 1; }
static int dial(void){ int s; if(isunix){ struct sockaddr_un a={.sun_family=AF_UNIX}; snprintf(a.sun_path,sizeof a.sun_path,"%.107s",target); s=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); if(!connect(s,(void*)&a,sizeof a))return s; }
    else { char h[256]; snprintf(h,sizeof h,"%.255s",target); char*c=strrchr(h,':'); if(!c)return -1; *c++=0; struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(atoi(c)),.sin_addr.s_addr=inet_addr(h)}; s=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0); int one=1; setsockopt(s,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one); if(!connect(s,(void*)&a,sizeof a))return s; } close(s); return -1; }
#define NW 8
static struct { pthread_mutex_t m; int s; } cn[NW];     /* m: held while a request is carried out and answered */
static void*worker(void*x){ int w_=(int)(intptr_t)x; C*c=calloc(1,sizeof*c); c->in=malloc(BFS_MSG); c->out=malloc(BFS_MSG); while(!quit){ int s=dial(); if(s<0){ usleep(200000); continue; } BfsHello hi={BFS_MAGIC,BFS_VERSION,instance,{0}}; memcpy(hi.token,token,64); BfsWelcome w;
        if(tx(s,&hi,sizeof hi)&&rx(s,&w,sizeof w)&&w.magic==BFS_MAGIC&&w.version==BFS_VERSION){ pthread_mutex_lock(&big); if(w.session!=session){ session=w.session; for(int i=0;i<NH;i++)if(ht[i].used)hdrop(&ht[i]); } pthread_mutex_unlock(&big); pthread_mutex_lock(&cn[w_].m); cn[w_].s=s; pthread_mutex_unlock(&cn[w_].m);
            while(rx(s,&c->q,sizeof c->q)){ if(c->q.len>BFS_MSG||(c->q.len&&!rx(s,c->in,c->q.len)))break; c->r.len=0; c->r.a=0; pthread_mutex_lock(&cn[w_].m); pthread_mutex_lock(&big); c->r.err=doit(c); if(intx&&(now()-txstart>5||pn>16384))checkpoint(); lastop=now(); pthread_mutex_unlock(&big); if(c->r.err)c->r.len=0; int ok=tx(s,&c->r,sizeof c->r)&&tx(s,c->out,c->r.len); pthread_mutex_unlock(&cn[w_].m); if(!ok)break; } }
        pthread_mutex_lock(&cn[w_].m); cn[w_].s=-1; pthread_mutex_unlock(&cn[w_].m); close(s); usleep(200000); } return 0; }
int main(int n,char**v){ int idle=0,only=0,conly=0; const char*layer=0; for(int i=1;i<n;i++){ if(!strcmp(v[i],"--recover"))only=1; else if(!strcmp(v[i],"-c"))conly=1; else if(!strcmp(v[i],"--written")&&i+1<n)tally=v[++i]; else if(!strcmp(v[i],"--scratch")&&i+1<n)layer=v[++i]; else if(!strcmp(v[i],"-t")&&i+1<n)snprintf(target,sizeof target,"%s",v[++i]); else if(!strcmp(v[i],"-u")&&i+1<n){ snprintf(target,sizeof target,"%s",v[++i]); isunix=1; } else if(!strcmp(v[i],"-i")&&i+1<n)idle=atoi(v[++i]); else if(!strcmp(v[i],"-k")&&i+1<n){ int f=open(v[++i],O_RDONLY); ssize_t k=f<0?-1:read(f,token,63); if(k<0){ perror(v[i]); return 2; } close(f); while(k&&(token[k-1]=='\n'||token[k-1]=='\r'))token[--k]=0; } else img=v[i]; }
    static char full[PATH_MAX]; if(!img||(!only&&!target[0])){ fprintf(stderr,"usage: nt-fs-disk (-t host:port | -u unixsocket) [-k tokenfile] [-i idle seconds] [-c | --scratch layer.qcow2] image.qcow2\n       nt-fs-disk --recover image.qcow2\n"); return 2; } if(!realpath(img,full)){ perror(img); return 2; } img=full; if(layer){ static char l2[PATH_MAX]; char t[PATH_MAX]; snprintf(t,sizeof t,"%s",layer); char*c=strrchr(t,'/'); const char*nm=strrchr(layer,'/'); nm=nm?nm+1:layer; if(c)*c=0; char d[PATH_MAX]; if(!realpath(c?(c==t?"/":t):".",d)||(size_t)snprintf(l2,sizeof l2,"%s/%s",d,nm)>=sizeof l2){ perror(layer); return 2; } under=img; img=l2; }
    const char*rt=getenv("XDG_RUNTIME_DIR"); uint64_t hsh=1469598103934665603ull; for(const char*p=img;*p;p++)hsh=(hsh^(uint8_t)*p)*1099511628211ull; snprintf(dir,sizeof dir,"%s/nt-fs-disk-%016llx",rt?rt:"/tmp",(unsigned long long)hsh); snprintf(raw,sizeof raw,"%s/disk",dir); snprintf(logp,sizeof logp,"%s.nt-fs-disk-log",img); static char o[4096]; if(mkdir(dir,0700)&&errno!=EEXIST){ perror(dir); return 1; } struct stat ds; if(lstat(dir,&ds)||!S_ISDIR(ds.st_mode)||ds.st_uid!=getuid()||(ds.st_mode&077)){ fprintf(stderr,"nt-fs-disk: %s is not ours\n",dir); return 1; }
    /* one session per image. The image server inherits this lock, so after a crash we wait here until it has let go of the image. */
    snprintf(o,sizeof o,"%.4000s.lock",dir); int lk=open(o,O_CREAT|O_RDWR|O_NOFOLLOW,0600); if(lk<0){ perror(o); return 1; } for(int i=0;flock(lk,LOCK_EX|LOCK_NB);i++){ if(i>=150){ fprintf(stderr,"nt-fs-disk: this image is already being served\n"); return 3; } usleep(100000); int w=open(raw,O_RDONLY|O_CLOEXEC|O_NONBLOCK); if(w>=0)close(w); /* wakes an image server that slept through its signal */ } RUN(o,"fusermount3","-uzq",raw);
    ntfs_log_set_handler(ntfs_log_handler_stderr); ntfs_log_set_levels(NTFS_LOG_LEVEL_ERROR|NTFS_LOG_LEVEL_CRITICAL|NTFS_LOG_LEVEL_PERROR);
    sigset_t ss; sigemptyset(&ss); sigaddset(&ss,SIGTERM); sigaddset(&ss,SIGINT); sigprocmask(SIG_BLOCK,&ss,0);
    int si=start_image(); if(si==-2){ stop_image(); return 3; } if(si||find_partition()){ fprintf(stderr,"nt-fs-disk: no readable Windows volume in this image\n"); stop_image(); return 1; } if(replay()){ stop_image(); return 1; } if(only){ stop_image(); return 0; }
    if(getrandom(&instance,8,0)!=8)return 1; instance|=1; for(int i=0;i<NH;i++)ht[i].gen=instance>>32; if(mountv(0)){ fprintf(stderr,"nt-fs-disk: no readable Windows volume in this image\n"); stop_image(); return 1; }
    if(conly&&!clean()){ ntfs_umount(vol,FALSE); stop_image(); return 4; }
    lastop=now(); for(int i=0;i<NW;i++){ pthread_mutex_init(&cn[i].m,0); cn[i].s=-1; } for(int i=0;i<NW;i++){ pthread_t t; pthread_create(&t,0,worker,(void*)(intptr_t)i); pthread_detach(t); } fprintf(stderr,"nt-fs-disk ready\n");
    for(;;){ struct timespec t={0,300000000}; int s=sigtimedwait(&ss,0,&t); pthread_mutex_lock(&big); double id=now()-lastop; int used=0; if(idle&&id>idle)for(int i=0;i<NH;i++)used|=ht[i].used; int go=s>0||(idle&&id>idle&&!used); if(!go&&intx&&id>1)checkpoint(); pthread_mutex_unlock(&big); if(!go)continue;
        /* let running requests finish and take no more; a request that arrives now is answered with "leaving" and done by whoever comes next */
        double was=lastop; for(int i=0;i<NW;i++)pthread_mutex_lock(&cn[i].m); if(s>0||lastop==was){ quit=1; pthread_mutex_lock(&big); break; } for(int i=0;i<NW;i++)pthread_mutex_unlock(&cn[i].m); }
    for(int i=0;i<NH;i++)if(ht[i].used)hdrop(&ht[i]); int bad=checkpoint(); cool(); bad|=ntfs_umount(vol,FALSE); if(!bad)bad=commit(); stop_image(); if(!bad){ unlink(logp); BfsRep bye={0,BFS_LEAVING,0}; for(int i=0;i<NW;i++)if(cn[i].s>=0)tx(cn[i].s,&bye,sizeof bye); } fprintf(stderr,bad?"nt-fs-disk: stopped with errors\n":"nt-fs-disk stopped\n"); fflush(0); _exit(bad!=0); }
