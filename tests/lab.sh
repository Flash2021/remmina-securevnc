#!/bin/bash
# Testa svnc-test contra o SecureVNCPlugin64.dsm real, carregado no Wine em localhost.
# uso: tests/lab.sh <svnc-test> <SecureVNCPlugin.dsm ou SecureVNCPlugin64.dsm> <pasta de trabalho>
# Requer: wine, mingw-w64, Xtigervnc (ou XTIGERVNC=/caminho).
set -u
AQUI=$(cd "$(dirname "$0")" && pwd); CLI=$(realpath "$1"); DSM=$(realpath "$2"); W=$3; mkdir -p "$W"; W=$(realpath "$W")
XT=${XTIGERVNC:-Xtigervnc}
export WINEPREFIX=${WINEPREFIX:-$W/wine} WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml="
PIDS=(); trap 'for p in "${PIDS[@]}"; do kill $p 2>/dev/null; done' EXIT
[ -d "$WINEPREFIX" ] || env -u DISPLAY -u WAYLAND_DISPLAY wine wineboot -i >/dev/null 2>&1
CXX=x86_64-w64-mingw32-g++; file -L "$DSM" | grep -q "PE32 " && CXX=i686-w64-mingw32-g++
$CXX -O1 -static -o "$W/lab_server.exe" "$AQUI/../lab/lab_server.cpp" -lws2_32 || exit 1
"$XT" :78 -rfbport 5978 -localhost -SecurityTypes None -geometry 1024x768 -depth 24 >"$W/x.log" 2>&1 & PIDS+=($!)
sleep .5; kill -0 $! 2>/dev/null || { echo "Xtigervnc não iniciou (porta 5978 ou tela :78 em uso?)"; cat "$W/x.log"; exit 1; }
# pasta com chave de autenticação de cliente
mkdir -p "$W/auth" "$W/base"; cp "$DSM" "$W/base/s.dsm"; cp "$DSM" "$W/auth/s.dsm"
openssl genrsa -traditional -out "$W/cli.pem" 2048 2>/dev/null
openssl rsa -in "$W/cli.pem" -traditional -outform DER -out "$W/20260101_Viewer_ClientAuth.pkey" 2>/dev/null
openssl rsa -in "$W/cli.pem" -RSAPublicKey_out -outform DER -out "$W/auth/20260101_Server_ClientAuth.pubkey" 2>/dev/null
srv() { ( cd "$W/$1"; exec env -u DISPLAY -u WAYLAND_DISPLAY wine "$W/lab_server.exe" s.dsm $2 5978 $3 "$4" $5 ) >"$W/srv$2.log" 2>&1 & PIDS+=($!); }
srv base 6101 0x104001 segredo novo;  srv base 6102 0x4001 segredo novo;   srv base 6103 0x104020 segredo novo
srv base 6104 0x104040 segredo novo;  srv base 6105 0x101001 segredo novo; srv base 6106 0x104001 "frase longa de teste" frase
srv base 6107 0x104001 "" vazia;      srv base 6108 0x104001 segredo antigo; srv base 6109 0x104001 "" mslogon
srv auth 6110 0x104001 segredo novo;  srv base 6111 0x102040 segredo novo; srv base 6112 0x24001 segredo novo
srv base 6113 0x107061 segredo novo
for p in $(seq 6101 6113); do for i in $(seq 100); do grep -q pronto "$W/srv$p.log" 2>/dev/null && break; sleep .2; done; done
t() { # nome porta senha saída-esperada texto-esperado opções...
  local n=$1 p=$2 s=$3 rc=$4 txt=$5; shift 5
  local o; o=$(printf '%s\n' "$s" | timeout 40 "$CLI" --host 127.0.0.1 --port $p --password-stdin "$@" 2>&1); local r=$?
  if [ $r = $rc ] && grep -qF -- "$txt" <<<"$o"; then echo "OK    $n"; else echo "FALHA $n (saída $r)"; sed 's/^/      /' <<<"$o"|head -20; fi; }
IMG="Full image received: 3145728"
{
t "0x73 AES-256-OFB, chave nova"        6101 segredo 0 "$IMG" &
t "0x73 AES-256-OFB, formato antigo"    6102 segredo 0 "$IMG" &
t "0x73 AES-256-CFB8"                   6103 segredo 0 "$IMG" &
t "0x73 3AES-256-CFB8"                  6104 segredo 0 "$IMG" &
t "0x73 AES-128-OFB"                    6105 segredo 0 "$IMG" &
t "0x73 3AES-192-CFB8"                  6111 segredo 0 "$IMG" &
t "0x73 RSA-512 recusada"               6112 segredo 12 "connection refused" --allow-legacy &
t "0x73 frase secreta"                  6106 "frase longa de teste" 0 "$IMG" &
t "0x73 sem senha"                      6107 "" 0 "$IMG" &
t "0x73 + segunda autenticação"         6109 "" 0 "$IMG" &
t "0x73 com chave de cliente"           6110 segredo 0 "client key" --client-key "$W/20260101_Viewer_ClientAuth.pkey" &
wait
t "chave de cliente ausente"            6110 segredo 12 "20260101_Viewer_ClientAuth.pkey" &
t "senha errada"                        6101 errada 11 "Authentication refused" &
t "impressão digital errada"            6101 segredo 12 "does NOT match" --fingerprint $(printf '%064d' 0) &
t "cifra automática = a mais forte"      6113 segredo 0 "3AES-256-CFB8" &
for c in 3AES-256-CFB8 AES-256-CFB8 AES-256-OFB 3AES-192-CFB8 AES-192-CFB8 AES-192-OFB 3AES-128-CFB8 AES-128-CFB8 AES-128-OFB; do
  t "cifra escolhida $c"                6113 segredo 0 "Cipher: $c" --cipher $c &
done
t "cifra não oferecida"                 6101 segredo 12 "does not offer AES-128-OFB. It offers: AES-256-OFB" --cipher AES-128-OFB &
wait
t "0x72 exige permissão"                6108 segredo 12 "0x72" &
t "0x72 permitido"                      6108 segredo 0 "$IMG" --allow-legacy &
t "0x72 senha errada"                   6108 errada 11 "Wrong password" --allow-legacy &
t "servidor sem SecureVNC"              5978 x 12 "unencrypted connection refused" &
t "endereço inexistente"                5978 x 12 "ERROR" --host /nao/existe --port 0 &
wait
} | sort | tee "$W/resultado.txt"
! grep -q FALHA "$W/resultado.txt"
