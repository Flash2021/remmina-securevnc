// Chama o SecureVNCPlugin real (32 ou 64 bits) pela posição na vtable (ABI MSVC),
// porque o MinGW gera dois destrutores virtuais e deslocaria os índices.
#pragma once
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
typedef unsigned char u8;
struct Dsm {
  void **obj; void **vt;
  template<class R,class...A> R call(int i,A...a){ return ((R(__thiscall*)(void*,A...))vt[i])(obj,a...); }
  u8* Transform(u8*p,int n,int*o){return call<u8*>(1,p,n,o);}
  u8* Restore(u8*p,int n,int*o){return call<u8*>(2,p,n,o);}
  void Free(void*p){call<void>(3,p);}
  const char* Err(){return call<const char*>(4);}
  const char* Desc(){return call<const char*>(5);}
  void Complete(){call<void>(6);}
  void ServerOptions(const char*s){call<void>(10,s);}
  void Password(const u8*p,int n){call<void>(11,p,n);}
  bool GetChallenge(u8**p,int*n,int s){return call<bool>(12,p,n,s);}
  bool HandleResponse(const u8*p,int n,int s,bool*more){return call<bool>(13,p,n,s,more);}
  void ViewerOptions(const char*s){call<void>(14,s);}
  bool HandleChallenge(const u8*p,int n,int s,bool*ok,bool*pp){return call<bool>(15,p,n,s,ok,pp);}
  bool GetResponse(u8**p,int*n,int s,bool*exp){return call<bool>(16,p,n,s,exp);}
};
static HMODULE g_dll;
static void dsm_load(const char*path){
  g_dll=LoadLibraryA(path); if(!g_dll){printf("LoadLibrary falhou %lu\n",GetLastError());exit(1);}
  ((int(*)())GetProcAddress(g_dll,"Startup"))();
}
static Dsm dsm_new(){ Dsm d; d.obj=((void**(*)())GetProcAddress(g_dll,"CreateIntegratedPluginInterface"))(); d.vt=(void**)d.obj[0]; return d; }
static void hexdump(const char*t,const u8*p,int n){printf("%s[%d]:",t,n);for(int i=0;i<n;i++)printf("%s%02x",i%32?"":"\n  ",p[i]);printf("\n");}
