// Servidor de laboratório: papel de servidor do SecureVNCPlugin64.dsm REAL (via Wine),
// com o fluxo de AuthSecureVNCPlugin/_old do UltraVNC, na frente de um VNC comum sem senha.
// uso: lab_server dsm porta portaVNC flags senha modo   modo: novo|frase|vazia|antigo|mslogon
#include "dsm.h"
static bool rx(SOCKET s,void*b,int n){char*p=(char*)b;while(n){int r=recv(s,p,n,0);if(r<=0)return false;p+=r;n-=r;}return true;}
static bool tx(SOCKET s,const void*b,int n){const char*p=(const char*)b;while(n){int r=send(s,p,n,0);if(r<=0)return false;p+=r;n-=r;}return true;}
static bool etx(Dsm&d,SOCKET s,const void*b,int n){int o=0;u8*t=d.Transform((u8*)b,n,&o);return tx(s,t,o);}
static bool erx(Dsm&d,SOCKET s,void*b,int n){int need=0,o=0;u8*t=d.Restore(NULL,n,&need);if(!rx(s,t,need))return false;d.Restore((u8*)b,need,&o);return o==n;}
struct Ctx{Dsm d;SOCKET a,b;};
static DWORD WINAPI up(void*v){Ctx*c=(Ctx*)v;char buf[4096];for(;;){ // cliente->VNC (lê 1 byte + o que houver)
  if(!erx(c->d,c->a,buf,1)||!tx(c->b,buf,1))break;}
  shutdown(c->b,SD_BOTH);shutdown(c->a,SD_BOTH);return 0;}
static const char*dsm,*flags,*pw,*mode;static int vport;
static void refuse(Dsm&d,SOCKET s,const char*m){unsigned int r=htonl(1),l=htonl(strlen(m));etx(d,s,&r,4);etx(d,s,&l,4);etx(d,s,m,strlen(m));}
static DWORD WINAPI client(void*v){
  SOCKET s=(SOCKET)v;char b[4096];Dsm d=dsm_new();int one=1;setsockopt(s,IPPROTO_TCP,TCP_NODELAY,(char*)&one,4);
  char opt[64];sprintf(opt,"SecureVNC;0;%s;",flags);d.ServerOptions(opt);
  bool old=!strcmp(mode,"antigo"),ms=!strcmp(mode,"mslogon"),phrase=!strcmp(mode,"frase"),empty=!strcmp(mode,"vazia");
  do{
    if(!tx(s,"RFB 003.008\n",12)||!rx(s,b,12))break;
    if(old){if(!tx(s,"\x02\x11\x72",3))break;}else if(!tx(s,"\x04\x11\x75\x73\x72",5))break; // igual ao servidor real
    if(!rx(s,b,1))break;printf("metodo 0x%02x\n",(u8)b[0]);if((u8)b[0]!=(old?0x72:0x73))break;
    if(old&&*pw)d.Password((const u8*)pw,strlen(pw));
    u8*ch=0;int n=0;if(!d.GetChallenge(&ch,&n,0)){printf("GetChallenge: %s\n",d.Err());break;}
    WORD w=n;tx(s,&w,2);tx(s,ch,n);d.Free(ch);
    if(!old){char m=(ms||empty)?2:phrase?1:0;tx(s,&m,1);}
    if(!rx(s,&w,2)||w>2024||!rx(s,b,w))break;
    bool more=false,ok=d.HandleResponse((u8*)b,w,0,&more);printf("HandleResponse %d %s\n",ok,d.Err());
    if(old){unsigned int r=htonl(ok?0:1);tx(s,&r,4);d.Complete();if(!ok){break;}}
    else{
      d.Complete();
      if(!ms&&!empty){if(!erx(d,s,&w,2)||w>2024||!erx(d,s,b,w))break;ok=ok&&w>=strlen(pw)&&!memcmp(pw,b,strlen(pw));}
      printf("senha %s\n",ok?"ok":"errada");
      if(!ok){refuse(d,s,"authentication rejected");break;}
      unsigned int r=ms?0xffffffff:0;etx(d,s,&r,4);
      if(ms){etx(d,s,"\x01\x01",2);if(!erx(d,s,b,1))break;r=0;etx(d,s,&r,4);printf("segunda autenticacao 0x%02x\n",b[0]);}
    }
    printf("%s\n",d.Desc());fflush(stdout);
    SOCKET k=socket(AF_INET,SOCK_STREAM,0);sockaddr_in a={};a.sin_family=AF_INET;a.sin_port=htons(vport);a.sin_addr.s_addr=inet_addr("127.0.0.1");
    setsockopt(k,IPPROTO_TCP,TCP_NODELAY,(char*)&one,4);
    if(connect(k,(sockaddr*)&a,sizeof a)){printf("VNC interno fora\n");break;}
    rx(k,b,12);tx(k,"RFB 003.008\n",12);rx(k,b,1);rx(k,b+1,b[0]);tx(k,"\x01",1);rx(k,b,4);
    Ctx c={d,s,k};HANDLE h=CreateThread(0,0,up,&c,0,0);
    for(;;){int r=recv(k,b,sizeof b,0);if(r<=0)break;if(!etx(d,s,b,r))break;}
    shutdown(s,SD_BOTH);shutdown(k,SD_BOTH);WaitForSingleObject(h,5000);closesocket(k);printf("sessao encerrada\n");
  }while(0);
  fflush(stdout);shutdown(s,SD_SEND);while(recv(s,b,sizeof b,0)>0);closesocket(s);return 0;}
int main(int c,char**v){setvbuf(stdout,0,_IONBF,0);dsm=v[1];vport=atoi(v[3]);flags=v[4];pw=v[5];mode=v[6];WSADATA w;WSAStartup(0x202,&w);dsm_load(dsm);
  SOCKET l=socket(AF_INET,SOCK_STREAM,0);sockaddr_in a={};a.sin_family=AF_INET;a.sin_port=htons(atoi(v[2]));a.sin_addr.s_addr=inet_addr("127.0.0.1");
  if(bind(l,(sockaddr*)&a,sizeof a)||listen(l,5)){printf("bind falhou\n");return 1;}printf("pronto %s %s\n",v[2],mode);
  for(;;){SOCKET s=accept(l,0,0);if(s==INVALID_SOCKET)break;CreateThread(0,0,client,(void*)s,0,0);}}
