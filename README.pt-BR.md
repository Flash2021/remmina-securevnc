# SecureVNC (UltraVNC DSM) para Remmina

[English](README.md)

Plugin nativo que acessa, dentro do Remmina, servidores UltraVNC protegidos por
`SecureVNCPlugin.dsm`/`SecureVNCPlugin64.dsm`, e os antigos que usam `MSRC4Plugin`. Não usa Wine nem o UltraVNC Viewer.
Ele acrescenta o protocolo **SecureVNC (UltraVNC DSM)** e não altera o plugin VNC original.

Feito para Remmina 1.4.43, LibVNCClient 0.9.15 e OpenSSL 3.5 (Ubuntu 26.04 AMD64).

## Compilar, instalar e reverter

    sudo apt install build-essential cmake pkg-config gettext libssl-dev libgtk-3-dev libvncserver-dev remmina-dev
    ./install.sh      # compila e instala o plugin e a tradução (pede sudo)
    ./uninstall.sh    # apaga só esses arquivos

Só compilar: `cmake -S . -B build && cmake --build build`.
Se o Remmina mudar de versão, recompile.

## Usar

1. Feche o Remmina de vez (`remmina -q`) e abra de novo.
2. Na lista da conexão rápida escolha **SVNC** e digite o `IP:5900`; ou crie um perfil (+)
   com o protocolo **SecureVNC (UltraVNC DSM)**. Para servidores sem essa criptografia, use VNC.
3. Informe a senha no perfil ou quando for pedida.

Opções na aba Avançado:

- **Pacote de criptografia**: automático (a mais forte oferecida) ou uma cifra fixa. O servidor
  define quais aceita; se a escolhida não for oferecida, a conexão é recusada com a lista dele.
  O `MSRC4Plugin` não negocia, então precisa ser escolhido aqui; o automático nunca o usa.
- **Chave do MSRC4Plugin**: o `rc4.key` (128 bits) do servidor, se ele usar um. Sem ele, a chave vem da senha VNC.
- **Impressão digital do servidor**: ver "Segurança".
- **Chave de cliente**: `*_Viewer_ClientAuth.pkey`, se o servidor exigir.
- **Permitir modo SecureVNC antigo**: método 0x72 e RSA de 1024 bits. Desligado por padrão.

## Teste sem interface gráfica

    build/svnc-test --host IP --port 5900

Aceita `--cipher`, `--fingerprint`, `--client-key` e `--allow-legacy`. Pede a senha no terminal, autentica, recebe uma tela inteira e sai. Uma conexão por teste.

## "Your connection has been rejected"

O UltraVNC conta toda conexão que não termina autenticada. Depois de cerca de seis
seguidas, bloqueia o IP por um tempo e responde isso antes de listar os métodos.
Aguarde um ou dois minutos sem tentar. Evite sondagens repetidas.

## Segurança

- A sessão usa AES (128 a 256 bits; OFB, CFB8 ou 3AES), com chaves trocadas por RSA.
  No 0x73 a senha só trafega dentro do canal cifrado.
- Nunca há queda para conexão sem cifra: sem SecureVNC no servidor, a conexão é recusada.
- Limite do protocolo: a identidade do servidor não é verificada por padrão, e as cifras
  não têm código de integridade. Alguém no meio da rede pode se passar pelo servidor.
  Para evitar isso, gere no Windows um `Server_SecureVNC.pkey` fixo (configuração do
  plugin DSM) e preencha a impressão digital no perfil. Sem o arquivo fixo, o servidor
  cria uma chave nova quando reinicia ou a cada conexão, e a impressão muda.
- O MSRC4Plugin é fraco: RC4 com a mesma sequência em toda conexão e sem conferir o servidor.
  Use só com servidores que não podem usar SecureVNC, em rede confiável.
- Senhas e chaves não são gravadas em log.

## Compatibilidade

| Plugin DSM do servidor | Situação |
|---|---|
| `SecureVNCPlugin64.dsm` 2.6 | testado |
| `SecureVNCPlugin.dsm` (32 bits) | testado |
| `MSRC4Plugin` 1.2.x / 1.4.0 | arquivo de chave e senha conferidos com o binário oficial 1.2.4; sessão completa com o plugin compilado do código do UltraVNC. Só RC4 de 128 bits e login por senha VNC |
| `AESV2`, `AESV3`, `ARC4`, `ARC4V3` | não suportado: não havia cópia original para testar |

Um arquivo `.dsm` é uma biblioteca do Windows e não pode ser carregado no Linux; por isso
o plugin reimplementa o protocolo.

Sobre o MSRC4Plugin:

- O UltraVNC recente se recusa a carregá-lo (exige funções que ele não tem), então só serve para
  servidores antigos. O teste usou o UltraVNC 1.4.3, com funções vazias acrescentadas ao plugin
  para ele carregar; servidores realmente antigos não foram testados.
- Nesse teste, o UltraVNC 1.4.3 entregou ao plugin uma senha VNC corrompida; o modo senha foi
  conferido com a senha certa fornecida por essas funções. Se a senha falhar, prefira o `rc4.key`.
- Nesse modo a imagem usa só ZRLE, Hextile, Raw e CopyRect.

## Fora do escopo

Escuta reversa, repetidor, transferência de arquivos do UltraVNC, MS-Logon III/IV e
cifras RC4, Blowfish, IDEA e CAST5 (o próprio DSM 2.6 já não as executa).

## Testes

    tests/lab.sh build/svnc-test ~/SecureVNC/SecureVNCPlugin64.dsm /tmp/lab

Carrega o DSM real no Wine como servidor em localhost e confere 30 casos.
Requer `wine`, `g++-mingw-w64-x86-64` (ou `g++-mingw-w64-i686` para o DSM de 32 bits) e `tigervnc-standalone-server`, só para testar.

## Estrutura

- `src/svnc_crypto.c`: formato das mensagens e cifras
- `src/securevnc.c`: conexão, negociação RFB e ponte local
- `src/svnc_cli.c`: ferramenta `svnc-test`
- `plugin/`: plugin do Remmina, derivado do `vnc_plugin.c` v1.4.43
- `lab/`, `tests/`: servidor de laboratório e testes
- `src/dsm_classic.c`: MSRC4Plugin e filtro do modo DSM antigo
- `tests/msrc4_server.py`, `tests/filter_test.c`: testes desse modo, sem Wine
- `po/`: traduções
- `docs/PROTOCOLO.md`: descrição do protocolo

Licença: GPL-2.0-or-later. Ver [LICENSE](LICENSE). Projeto independente, sem vínculo com Remmina ou UltraVNC.
Nenhum arquivo do UltraVNC é distribuído aqui.
