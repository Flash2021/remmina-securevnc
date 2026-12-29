/* SecureVNC (UltraVNC DSM) - cliente nativo para Linux.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Uso: svnc_new -> svnc_handshake -> svnc_start_bridge -> svnc_free.
 * O descritor devolvido por svnc_start_bridge fala RFB 3.8 comum com o
 * processo local; toda a rede continua cifrada. */
#ifndef SECUREVNC_H
#define SECUREVNC_H
#include <stdbool.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	SVNC_OK = 0,
	SVNC_ERR_AUTH,      /* senha recusada: vale pedir outra */
	SVNC_ERR_FATAL,     /* rede, protocolo, chave do servidor... */
	SVNC_ERR_CANCELLED  /* cancelado pelo usuário */
} svnc_status;

typedef struct {
	const char *host;          /* nome, IPv4, IPv6 ou caminho com port == 0 (soquete unix) */
	int port;
	int timeout_s;             /* 0 = 30 s */
	const char *fingerprint;   /* SHA-256 da chave do servidor (hex, ':' opcional) ou NULL */
	const char *client_key;    /* arquivo *_Viewer_ClientAuth.pkey ou NULL */
	const char *cipher;        /* nome exato (ex.: "AES-256-OFB") ou NULL = a mais forte oferecida;
	                            * "MSRC4" = MSRC4Plugin, que não negocia: precisa ser escolhido */
	const char *dsm_key;       /* rc4.key do MSRC4Plugin, ou NULL para derivar da senha VNC */
	bool allow_legacy_auth;    /* aceita 0x72 e RSA < 2048 */
	/* Devolve a senha alocada com malloc (será apagada e liberada), ou NULL se cancelada. */
	char *(*get_password)(void *user, bool passphrase);
	bool (*should_stop)(void *user);
	void (*log)(void *user, const char *msg);  /* nunca recebe segredos */
	void *user;
} svnc_options;

typedef struct svnc_session svnc_session;

svnc_session *svnc_new(const svnc_options *opt);
svnc_status svnc_handshake(svnc_session *s);
const char *svnc_error(const svnc_session *s);
const char *svnc_cipher(const svnc_session *s);
const char *svnc_fingerprint(const svnc_session *s);
/* Inicia a ponte e transfere a ela a conexão. -1 em caso de erro. */
int svnc_start_bridge(svnc_session *s);
void svnc_free(svnc_session *s);

#ifdef __cplusplus
}
#endif
#endif
