# Protocolo SecureVNC (métodos 0x72 e 0x73)

Levantado do código do UltraVNC (commit 1c98bda6, e tags 1.2.4 e 1.4.3.6-final para o fluxo),
de `x11vnc/src/enc.h` e do SecureVNCPlugin64.dsm 2.6.0.0, cujo código não é público.
Inteiros do plugin são little-endian; os do RFB, big-endian.

## Fluxo 0x73

1. Servidor: `u16 tamanho`, desafio, `u8 modo` (0 senha VNC, 1 frase secreta, 2 nenhuma).
2. Cliente: `u16 tamanho`, resposta. A partir daqui os dois sentidos são cifrados.
3. Se modo != 2, cliente: `u16 tamanho`, senha.
4. Servidor: `u32` resultado (0 ok, 1 falha + motivo, 0xFFFFFFFF nova lista de métodos).

No 0x72 não há `modo` nem passo 3; a senha é usada para embrulhar a chave pública,
e a cifra começa depois do `u32` de resultado.

## Desafio

    u8 id = 1 | u8 nível (1..3) | u32 n + identificação | u32 opções
    u16 n + nome da chave de cliente | salt[8] | IV[16]
    u16 n + AES-256-OFB(chave pública PKCS#1 DER) | SHA1(salt || DER)

Chave do embrulho, a partir da senha ou de uma constante pública de 32 bytes:

- opção 0x800000: PBKDF2-HMAC-SHA1(senha, salt, 4097 iterações, 32 bytes)
- sem ela: EVP_BytesToKey(SHA1, salt, senha, 11 iterações)

## Opções

    0x01 AES-OFB   0x20 AES-CFB8   0x40 3AES-CFB8
    0x02 RC4  0x04 Blowfish  0x08 e 0x10 IDEA/CAST5 (não suportadas aqui)
    0x1000 128 bits  0x2000 192 bits  0x4000 256 bits
    0x10000 exige chave de cliente   0x20000 frase secreta
    0x40000 embrulho de 56 bits      0x800000 derivação nova

## Resposta

    u32 cifra escolhida | u16 n + RSA-PKCS1(segredo) | u16 n + assinatura

A assinatura é RSA-SHA1 sobre `DER || segredo`, ou vazia.

- Derivação nova: segredo de (tamanho RSA - 12) bytes aleatórios. Os últimos 16 são o IV;
  o resto é dividido em 2 partes (6 no 3AES), cada uma passada por PBKDF2-HMAC-SHA1 sem salt,
  4097 iterações. Parte 0: servidor para cliente. Parte 1: cliente para servidor.
- 3AES: cifra-decifra-cifra com as partes 0,2,4 (servidor) e 1,3,5 (cliente).
- Derivação antiga: o segredo são as duas chaves em sequência, IV zero.

## Integração

A LibVNCClient não permite trocar o transporte por fora. A ponte entrega a ela um lado de um
`socketpair` já em texto claro, dentro do mesmo processo, com RFB 3.8 e método "None"; se o
servidor pede outra autenticação (MS-Logon II), a lista dele segue direto à LibVNCClient.

## MSRC4Plugin (modo DSM antigo)

Levantado de `DSMPlugin/MSRC4Plugin`, `vsocket.cpp`, `vncclient.cpp` e do visualizador do UltraVNC.

- Cada lado envia 27 bytes (salt[11] e IV[16], sem uso no RC4) e cifra todo o resto com RC4-128,
  desde a versão RFB. A chave é a mesma nos dois sentidos.
- Chave: MD5 da senha VNC (até 8 caracteres), ou arquivo `rc4.key`: `"128-bit"`, u32 76 e um
  SIMPLEBLOB da CryptoAPI, com a chave invertida no deslocamento 23.
- Autenticação RFB comum (tipo 2) dentro do canal.
- Depois do ServerInit o RFB muda: toda mensagem, nos dois sentidos, vem precedida de uma cópia
  do byte de tipo; e cada retângulo codificado traz, após o cabeçalho de 12 bytes, um u32 com o
  tamanho dos dados. CopyRect e pseudocodificações não têm esse tamanho.
