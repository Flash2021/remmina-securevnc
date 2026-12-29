// Handshake DSM real <-> DSM real, para observar o formato. uso: oracle dsm flagsHex senhaServidor senhaCliente
#include "dsm.h"
int main(int c,char**v){
  dsm_load(v[1]); printf("%s\n",((char*(*)())GetProcAddress(g_dll,"Description"))());
  Dsm s=dsm_new(),k=dsm_new();
  for(int i=0;i<17;i++)printf("vt%d=%llx ",i,(unsigned long long)((char*)s.vt[i]-(char*)g_dll));
  char opt[100]; sprintf(opt,"SecureVNC;0;%s;",v[2]);
  s.ServerOptions(strcmp(v[2],"-")?opt:""); 
  if(c>3&&*v[3])s.Password((u8*)v[3],strlen(v[3]));
  k.Password(NULL,0);
  bool more=true;
  for(int q=0;more&&q<4;q++){
    u8*p=0;int n=0; bool r=s.GetChallenge(&p,&n,q); printf("\nGetChallenge %d err=%s\n",r,s.Err()); if(!r)return 1;
    hexdump("challenge",p,n);
    bool ok=false,pp=false; r=k.HandleChallenge(p,n,q,&ok,&pp); printf("HandleChallenge %d ok=%d pp=%d err=%s\n",r,ok,pp,k.Err());
    if(r&&!ok&&c>4){k.Password((u8*)v[4],strlen(v[4]));r=k.HandleChallenge(p,n,q,&ok,&pp);printf("HandleChallenge2 %d ok=%d pp=%d err=%s\n",r,ok,pp,k.Err());}
    if(!r||!ok)return 1;
    u8*a=0;int m=0;bool ex=false; r=k.GetResponse(&a,&m,q,&ex); printf("GetResponse %d exp=%d err=%s\n",r,ex,k.Err()); hexdump("response",a,m);
    r=s.HandleResponse(a,m,q,&more); printf("HandleResponse %d more=%d err=%s\n",r,more,s.Err());
  }
  s.Complete();k.Complete(); printf("S:%s\nC:%s\n",s.Desc(),k.Desc());
  u8 z[40]={0};int o=0;
  for(int i=0;i<2;i++){u8*t=s.Transform(z,40,&o);hexdump("S->C zeros",t,o);
   int need=0;u8*b=k.Restore(NULL,40,&need);printf("need=%d\n",need);memcpy(b,t,need);u8 out[80];/* passo 2 */u8*w=k.Restore(out,need,&o);hexdump("restaurado",out,o);}
  u8*t=k.Transform(z,40,&o);hexdump("C->S zeros",t,o);
}
