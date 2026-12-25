/* SPDX-License-Identifier: GPL-2.0-or-later */
// LZNT1, XPRESS-Huffman and LZX (WOF variant). Every read and write is bounds checked: input is untrusted.
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
int lznt1(const u8*s,size_t sn,u8*d,size_t dn){size_t i=0,o=0;
 while(i+2<=sn&&o<dn){u16 h=s[i]|s[i+1]<<8;if(!h)break;i+=2;size_t n=(h&0xfff)+1,e=i+n,base=o;if(e>sn)return -1;
  if(!(h&0x8000)){if(n>dn-o)n=dn-o;memcpy(d+o,s+i,n);o+=n;i=e;}
  else{while(i<e&&o<dn){u8 f=s[i++];for(int b=0;b<8&&i<e&&o<dn;b++){if(!(f>>b&1)){d[o++]=s[i++];continue;}if(i+2>e)return -1;u16 t=s[i]|s[i+1]<<8;i+=2;int lb=12;for(size_t p=o-base;p>16;p=(p+1)/2,lb--);if(lb<4)lb=4;
     size_t len=(t&((1<<lb)-1))+3,off=(t>>lb)+1;if(off>o-base)return -1;while(len--&&o<dn){d[o]=d[o-off];o++;}}}i=e;}
  if(o<base+4096){size_t z=base+4096;if(z>dn)z=dn;memset(d+o,0,z-o);o=z;}}
 memset(d+o,0,dn-o);return 0;}
typedef struct{u16 cnt[17];u16 sym[1024];int n;}H;
static int mk(H*h,const u8*l,int n){int c=0;memset(h->cnt,0,sizeof h->cnt);for(int i=0;i<n;i++){if(l[i]>16)return -1;h->cnt[l[i]]++;}h->cnt[0]=0;u16 of[18];of[1]=0;for(int i=1;i<17;i++)of[i+1>17?17:i+1]=of[i]+h->cnt[i];for(int i=0;i<n;i++)if(l[i]){h->sym[of[l[i]]++]=i;c++;}h->n=c;int left=1;for(int i=1;i<17;i++){left=left*2-h->cnt[i];if(left<0)return -1;}return 0;}
typedef struct{const u8*s;size_t n,i;uint64_t b;int k;int bad;}R;
static void need(R*r,int c){while(r->k<c){u32 w=0;if(r->i+2<=r->n)w=r->s[r->i]|r->s[r->i+1]<<8;else if(r->i>r->n+8)r->bad=1;r->i+=2;r->b=r->b<<16|w;r->k+=16;}}
static u32 get(R*r,int c){if(!c)return 0;need(r,c);r->k-=c;return (r->b>>r->k)&((1u<<c)-1);}
static int dec(R*r,H*h){int code=0,first=0,idx=0;need(r,16);for(int l=1;l<17;l++){code|=(r->b>>(r->k-l))&1;int c=h->cnt[l];if(code-first<c){r->k-=l;return h->sym[idx+code-first];}idx+=c;first=(first+c)<<1;code<<=1;}r->bad=1;return 0;}
int xpress(const u8*s,size_t sn,u8*d,size_t dn){if(sn<256)return -1;u8 l[512];for(int i=0;i<256;i++){l[2*i]=s[i]&15;l[2*i+1]=s[i]>>4;}H h;if(mk(&h,l,512))return -2;R r={s,sn,256,0,0,0};size_t o=0;
 // extra length bytes are taken from the byte stream right after the 16-bit words already loaded; at least 16 bits stay buffered beyond the current symbol
 need(&r,32);
 while(o<dn){int y=dec(&r,&h);need(&r,16);if(r.bad)return -3;if(y<256){d[o++]=y;continue;}y-=256;u32 len=y&15;int ob=y>>4;
  if(len==15){if(r.i>=sn)return -4;len=s[r.i++];if(len==255){if(r.i+2>sn)return -4;len=s[r.i]|s[r.i+1]<<8;r.i+=2;if(len<15)return -5;}else len+=15;}
  u32 off=(1u<<ob)|get(&r,ob);need(&r,16);
  len+=3;if(off>o)return -6;while(len--&&o<dn){d[o]=d[o-off];o++;}}return 0;}
static int lens(R*r,u8*l,int a,int b){u8 p[20];for(int i=0;i<20;i++)p[i]=get(r,4);H h;if(mk(&h,p,20))return -1;while(a<b){int y=dec(r,&h);if(r->bad)return -1;int n;if(y<17){l[a]=(l[a]-y+17)%17;a++;}else if(y==17){n=get(r,4)+4;while(n--&&a<b)l[a++]=0;}else if(y==18){n=get(r,5)+20;while(n--&&a<b)l[a++]=0;}else{n=get(r,1)+4;y=dec(r,&h);if(y>16)return -1;u8 v=(l[a]-y+17)%17;while(n--&&a<b)l[a++]=v;}}return 0;}
int lzx(const u8*s,size_t sn,u8*d,size_t dn){R r={s,sn,0,0,0,0};static const int NS=256+30*8;u8 ml[256+30*8],ll[249];memset(ml,0,sizeof ml);memset(ll,0,sizeof ll);u32 q[3]={1,1,1};size_t o=0;static const u8 eb[30]={0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};u32 pb[30];pb[0]=0;for(int i=1;i<30;i++)pb[i]=pb[i-1]+(1u<<eb[i-1]);
 while(o<dn){int t=get(&r,3);u32 bs=get(&r,1)?32768:get(&r,16);if(r.bad||!bs||bs>dn-o)return -1;
  if(t==3){ if(r.k%16==0&&0){} int k=r.k%16;r.k-=k; if(!k){ /* already aligned: a full padding word is present */ get(&r,16);} r.i-=r.k/8;r.k=0;r.b=0;if(r.i+12+bs>sn)return -2;for(int i=0;i<3;i++){memcpy(&q[i],s+r.i,4);r.i+=4;}memcpy(d+o,s+r.i,bs);o+=bs;r.i+=bs+(bs&1);continue;}
  if(t!=1&&t!=2)return -3;H a,m,l;if(t==2){u8 al[8];for(int i=0;i<8;i++)al[i]=get(&r,3);if(mk(&a,al,8))return -4;}
  if(lens(&r,ml,0,256)||lens(&r,ml,256,NS)||mk(&m,ml,NS)||lens(&r,ll,0,249)||mk(&l,ll,249))return -5;size_t e=o+bs;
  while(o<e){int y=dec(&r,&m);if(r.bad)return -6;if(y<256){d[o++]=y;continue;}y-=256;u32 n=y&7;int sl=y>>3;if(n==7)n+=dec(&r,&l);n+=2;u32 f;
   if(sl<3){f=q[sl];q[sl]=q[0];q[0]=f;}else{int x=eb[sl];u32 v=0;if(t==2&&x>=3){v=get(&r,x-3)<<3;v+=dec(&r,&a);}else v=get(&r,x);f=pb[sl]+v-2;q[2]=q[1];q[1]=q[0];q[0]=f;}
   if(!f||f>o||n>e-o)return -7;while(n--){d[o]=d[o-f];o++;}}}
 if(dn>10)for(size_t i=0;i<dn-10;){if(d[i]!=0xE8){i++;continue;}int32_t v;memcpy(&v,d+i+1,4);if(v>=-(int32_t)i&&v<12000000){v=v>=0?v-(int32_t)i:v+12000000;memcpy(d+i+1,&v,4);}i+=5;}
 return 0;}
