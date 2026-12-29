/* Conexão, negociação RFB 3.8 (0x73/0x72) e ponte local do SecureVNC.
 * SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "securevnc.h"
#include "svnc_crypto.h"
#include "dsm_classic.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libintl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define _(s) dgettext(SVNC_DOMAIN, s)
#define SEC_PLUGIN_OLD 0x72
#define SEC_PLUGIN_NEW 0x73
#define AUTH_OK 0u
#define AUTH_FAILED 1u
#define AUTH_TOO_MANY 2u
#define AUTH_CONTINUE 0xffffffffu

struct svnc_session {
	svnc_options o;
	char *host, *want_fp, *client_key, *want_cipher, *dsm_key;
	int fd;
	bool encrypted;     /* handshake concluído: passa pela cifra */
	bool more_auth;     /* servidor pediu outra autenticação (MS-Logon) */
	svnc_stream rx, tx;
	bool classic;       /* MSRC4: o fluxo todo passa por rc_rx/rc_tx */
	rc4_state rc_rx, rc_tx;
	const char *cipher;
	char fp[65];
	char err[512];
};

static char *dup0(const char *s) { return s && *s ? strdup(s) : NULL; }

static void wipe(char *s)
{
	if (s) {
		OPENSSL_cleanse(s, strlen(s));
		free(s);
	}
}

static svnc_status fail(svnc_session *s, svnc_status st, const char *fmt, ...)
{
	va_list a;
	va_start(a, fmt);
	vsnprintf(s->err, sizeof(s->err), fmt, a);
	va_end(a);
	return st;
}

static void logmsg(svnc_session *s, const char *fmt, ...)
{
	char b[512];
	va_list a;
	if (!s->o.log)
		return;
	va_start(a, fmt);
	vsnprintf(b, sizeof(b), fmt, a);
	va_end(a);
	s->o.log(s->o.user, b);
}

svnc_session *svnc_new(const svnc_options *opt)
{
	svnc_session *s = calloc(1, sizeof(*s));
	if (!s)
		return NULL;
	s->o = *opt;
	if (s->o.timeout_s <= 0)
		s->o.timeout_s = 30;
	s->fd = -1;
	s->host = dup0(opt->host);
	s->want_fp = dup0(opt->fingerprint);
	s->client_key = dup0(opt->client_key);
	s->want_cipher = dup0(opt->cipher);
	s->dsm_key = dup0(opt->dsm_key);
	s->o.host = s->o.fingerprint = s->o.client_key = s->o.cipher = s->o.dsm_key = NULL;
	return s;
}

void svnc_free(svnc_session *s)
{
	if (!s)
		return;
	if (s->fd >= 0)
		close(s->fd);
	svnc_stream_free(&s->rx);
	svnc_stream_free(&s->tx);
	free(s->host);
	free(s->want_fp);
	free(s->client_key);
	free(s->want_cipher);
	free(s->dsm_key);
	OPENSSL_cleanse(s, sizeof(*s));
	free(s);
}

const char *svnc_error(const svnc_session *s) { return s->err; }
const char *svnc_cipher(const svnc_session *s) { return s->cipher ? s->cipher : ""; }
const char *svnc_fingerprint(const svnc_session *s) { return s->fp; }

static bool decrypt(svnc_session *s, uint8_t *b, size_t n)
{
	if (!s->classic)
		return svnc_stream_apply(&s->rx, b, n);
	rc4_apply(&s->rc_rx, b, n);
	return true;
}

static bool encrypt(svnc_session *s, uint8_t *b, size_t n)
{
	if (!s->classic)
		return svnc_stream_apply(&s->tx, b, n);
	rc4_apply(&s->rc_tx, b, n);
	return true;
}

/* ---- rede com prazo e cancelamento ---- */

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static svnc_status wait_fd(svnc_session *s, short ev, int64_t deadline)
{
	for (;;) {
		if (s->o.should_stop && s->o.should_stop(s->o.user))
			return fail(s, SVNC_ERR_CANCELLED, _("Connection cancelled"));
		int64_t left = deadline - now_ms();
		if (left <= 0)
			return fail(s, SVNC_ERR_FATAL, _("Timed out waiting for the server"));
		struct pollfd p = { s->fd, ev, 0 };
		int r = poll(&p, 1, left > 200 ? 200 : (int)left);
		if (r > 0)
			return SVNC_OK;
		if (r < 0 && errno != EINTR)
			return fail(s, SVNC_ERR_FATAL, _("Network error: %s"), strerror(errno));
	}
}

static svnc_status rd(svnc_session *s, void *buf, size_t n)
{
	uint8_t *p = buf;
	size_t got = 0;
	int64_t dl = now_ms() + s->o.timeout_s * 1000LL;
	while (got < n) {
		ssize_t r = recv(s->fd, p + got, n - got, 0);
		if (r > 0) {
			got += (size_t)r;
		} else if (r == 0) {
			return fail(s, SVNC_ERR_FATAL, _("The server closed the connection during the handshake"));
		} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
			svnc_status st = wait_fd(s, POLLIN, dl);
			if (st)
				return st;
		} else if (errno != EINTR) {
			return fail(s, SVNC_ERR_FATAL, _("Network error: %s"), strerror(errno));
		}
	}
	if (s->encrypted && !decrypt(s, buf, n))
		return fail(s, SVNC_ERR_FATAL, _("Could not decrypt server data"));
	return SVNC_OK;
}

/* Em modo cifrado altera buf. */
static svnc_status wr(svnc_session *s, uint8_t *buf, size_t n)
{
	size_t sent = 0;
	int64_t dl = now_ms() + s->o.timeout_s * 1000LL;
	if (s->encrypted && !encrypt(s, buf, n))
		return fail(s, SVNC_ERR_FATAL, _("Could not encrypt data"));
	while (sent < n) {
		ssize_t r = send(s->fd, buf + sent, n - sent, MSG_NOSIGNAL);
		if (r > 0) {
			sent += (size_t)r;
		} else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			svnc_status st = wait_fd(s, POLLOUT, dl);
			if (st)
				return st;
		} else if (errno != EINTR) {
			return fail(s, SVNC_ERR_FATAL, _("Network error: %s"), strerror(errno));
		}
	}
	return SVNC_OK;
}

static svnc_status try_connect(svnc_session *s, int family, const struct sockaddr *sa, socklen_t len)
{
	int e = 0;
	socklen_t el = sizeof(e);
	s->fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (s->fd < 0)
		return fail(s, SVNC_ERR_FATAL, "socket: %s", strerror(errno));
	if (connect(s->fd, sa, len) == 0)
		return SVNC_OK;
	if (errno == EINPROGRESS) {
		svnc_status st = wait_fd(s, POLLOUT, now_ms() + s->o.timeout_s * 1000LL);
		if (!st) {
			getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &e, &el);
			if (!e)
				return SVNC_OK;
			st = fail(s, SVNC_ERR_FATAL, _("Could not connect to %s:%d: %s"), s->host, s->o.port, strerror(e));
		}
		close(s->fd);
		s->fd = -1;
		return st;
	}
	e = errno;
	close(s->fd);
	s->fd = -1;
	return fail(s, SVNC_ERR_FATAL, _("Could not connect to %s:%d: %s"), s->host, s->o.port, strerror(e));
}

static svnc_status do_connect(svnc_session *s)
{
	svnc_status st = SVNC_ERR_FATAL;
	if (!s->host)
		return fail(s, SVNC_ERR_FATAL, _("Enter the server address"));
	if (s->o.port == 0) {
		struct sockaddr_un u = { .sun_family = AF_UNIX };
		if (strlen(s->host) >= sizeof(u.sun_path))
			return fail(s, SVNC_ERR_FATAL, _("Socket path too long"));
		strcpy(u.sun_path, s->host);
		return try_connect(s, AF_UNIX, (struct sockaddr *)&u, sizeof(u));
	}
	struct addrinfo h = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res = NULL;
	char port[12];
	snprintf(port, sizeof(port), "%d", s->o.port);
	int e = getaddrinfo(s->host, port, &h, &res);
	if (e)
		return fail(s, SVNC_ERR_FATAL, _("Address \"%s\" not found: %s"), s->host, gai_strerror(e));
	for (struct addrinfo *a = res; a; a = a->ai_next) {
		st = try_connect(s, a->ai_family, a->ai_addr, a->ai_addrlen);
		if (st == SVNC_OK || st == SVNC_ERR_CANCELLED)
			break;
	}
	freeaddrinfo(res);
	if (st == SVNC_OK) {
		int on = 1;
		unsigned ms = (unsigned)s->o.timeout_s * 1000u;
		setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
		setsockopt(s->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
		setsockopt(s->fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, sizeof(ms));
	}
	return st;
}

/* ---- negociação ---- */

/* Lê "tamanho(u32 BE) + texto" e coloca em s->err, sem caracteres de controle. */
static svnc_status read_reason(svnc_session *s, svnc_status st, const char *prefix)
{
	uint8_t l[4], t[401];
	if (rd(s, l, 4))
		return fail(s, st, "%s", prefix);
	uint32_t n = (uint32_t)l[0] << 24 | l[1] << 16 | l[2] << 8 | l[3];
	if (n > 4095)
		return fail(s, st, "%s", prefix);
	if (n > 400)
		n = 400;
	if (rd(s, t, n))
		return fail(s, st, "%s", prefix);
	for (uint32_t i = 0; i < n; i++)
		if (t[i] < 32 || t[i] == 127)
			t[i] = ' ';
	t[n] = 0;
	return fail(s, st, "%s: %s", prefix, (char *)t);
}

static svnc_status check_fingerprint(svnc_session *s, const uint8_t *der, size_t n)
{
	uint8_t h[32];
	char want[65];
	size_t j = 0;
	if (!EVP_Digest(der, n, h, NULL, EVP_sha256(), NULL))
		return fail(s, SVNC_ERR_FATAL, _("Could not compute the fingerprint"));
	for (int i = 0; i < 32; i++)
		sprintf(s->fp + 2 * i, "%02x", h[i]);
	logmsg(s, _("SecureVNC: server key SHA-256 fingerprint: %s"), s->fp);
	if (!s->want_fp)
		return SVNC_OK;
	for (const char *p = s->want_fp; *p; p++) {
		if (*p == ':' || isspace((unsigned char)*p))
			continue;
		if (!isxdigit((unsigned char)*p) || j >= 64)
			return fail(s, SVNC_ERR_FATAL, _("The configured fingerprint is invalid (expected a hexadecimal SHA-256)"));
		want[j++] = (char)tolower((unsigned char)*p);
	}
	want[j] = 0;
	if (strcmp(want, s->fp))
		return fail(s, SVNC_ERR_FATAL,
			    _("The server key does NOT match the configured fingerprint. Received: %s"), s->fp);
	return SVNC_OK;
}

static svnc_status ask_password(svnc_session *s, bool passphrase, char **pw)
{
	*pw = s->o.get_password ? s->o.get_password(s->o.user, passphrase) : NULL;
	return *pw ? SVNC_OK : fail(s, SVNC_ERR_CANCELLED, _("Authentication cancelled"));
}

static svnc_status plugin_auth(svnc_session *s, uint8_t scheme)
{
	uint8_t l[2], mode = 2, *ch = NULL, *der = NULL, *resp = NULL;
	size_t n, der_len = 0, resp_len = 0;
	char *pw = NULL;
	EVP_PKEY *srv = NULL, *cli = NULL;
	svnc_challenge c;
	svnc_status st;

	if ((st = rd(s, l, 2)))
		return st;
	n = (size_t)(l[0] | l[1] << 8);
	if (!(ch = malloc(n ? n : 1)))
		return fail(s, SVNC_ERR_FATAL, _("Out of memory"));
	if ((st = rd(s, ch, n)) || (scheme == SEC_PLUGIN_NEW && (st = rd(s, &mode, 1))))
		goto end;
	st = SVNC_ERR_FATAL;
	if (!svnc_challenge_parse(ch, n, &c, s->err, sizeof(s->err)))
		goto end;

	svnc_unwrap u = svnc_challenge_unwrap(&c, NULL, &der, &der_len);
	if (u == SVNC_UNWRAP_BAD_PASSWORD) {
		/* Aqui a senha embaralha a chave pública: quem escutar a rede pode
		 * testar senhas offline. Só com autorização explícita. */
		if (!s->o.allow_legacy_auth) {
			fail(s, st, _("The server only offers legacy SecureVNC authentication, which exposes the password to offline attacks. Enable \"Allow legacy SecureVNC mode\" to accept it"));
			goto end;
		}
		if ((st = ask_password(s, c.flags & SVNC_F_PASSPHRASE, &pw)))
			goto end;
		u = svnc_challenge_unwrap(&c, pw, &der, &der_len);
		if (u == SVNC_UNWRAP_BAD_PASSWORD) {
			st = fail(s, SVNC_ERR_AUTH, _("Wrong password"));
			goto end;
		}
		st = SVNC_ERR_FATAL;
	}
	if (u != SVNC_UNWRAP_OK) {
		fail(s, st, _("Could not read the server key"));
		goto end;
	}
	const uint8_t *q = der;
	srv = d2i_PublicKey(EVP_PKEY_RSA, NULL, &q, (long)der_len);
	if (!srv) {
		fail(s, st, _("Invalid server public key"));
		goto end;
	}
	int bits = EVP_PKEY_get_bits(srv);
	if (bits < 1024 || (bits < 2048 && !s->o.allow_legacy_auth)) {
		fail(s, st, bits < 1024 ? _("The server RSA key has only %d bits; connection refused") :
			_("The server RSA key has only %d bits. Enable \"Allow legacy SecureVNC mode\" to accept it"),
		     bits);
		goto end;
	}
	/* Confere o servidor antes de mandar qualquer coisa a ele. */
	if ((st = check_fingerprint(s, der, der_len)))
		goto end;
	st = SVNC_ERR_FATAL;
	uint32_t sel = svnc_select_cipher(c.flags, s->want_cipher, &s->cipher);
	if (!sel) {
		char offered[256];
		if (s->want_cipher && svnc_list_ciphers(c.flags, offered, sizeof(offered)))
			fail(s, st, _("The server does not offer %s. It offers: %s"), s->want_cipher, offered);
		else
			fail(s, st, _("The server does not offer AES (options 0x%08x)"), c.flags);
		goto end;
	}
	if ((c.flags & SVNC_F_CLIENT_AUTH) && s->client_key && !(cli = svnc_load_client_key(s->client_key))) {
		fail(s, st, _("Could not read the client key %s"), s->client_key);
		goto end;
	}
	if (!svnc_build_response(&c, der, der_len, srv, cli, sel, &s->rx, &s->tx, &resp, &resp_len, s->err, sizeof(s->err)))
		goto end;
	l[0] = (uint8_t)resp_len;
	l[1] = (uint8_t)(resp_len >> 8);
	if ((st = wr(s, l, 2)) || (st = wr(s, resp, resp_len)))
		goto end;
	logmsg(s, _("SecureVNC: method 0x%02x, %s, RSA-%d%s"), scheme, s->cipher, bits,
	       c.flags & SVNC_F_CLIENT_AUTH ? _(", client key") : "");

	if (scheme == SEC_PLUGIN_NEW) {
		s->encrypted = true;
		if (mode != 2) {
			/* A senha segue já dentro do canal cifrado. */
			if (!pw && (st = ask_password(s, mode == 1, &pw)))
				goto end;
			size_t pl = strlen(pw);
			uint8_t m[2 + 255];
			if (pl > 255)
				pl = 255;
			m[0] = (uint8_t)pl;
			m[1] = 0;
			memcpy(m + 2, pw, pl);
			st = wr(s, m, 2 + pl);
			OPENSSL_cleanse(m, sizeof(m));
		}
	}
end:
	wipe(pw);
	EVP_PKEY_free(srv);
	EVP_PKEY_free(cli);
	free(ch);
	free(der);
	free(resp);
	return st;
}

static svnc_status auth_result(svnc_session *s, bool reason)
{
	uint8_t r[4];
	svnc_status st = rd(s, r, 4);
	if (st)
		return st;
	if (!(r[0] | r[1] | r[2] | r[3]))
		return SVNC_OK;
	return reason ? read_reason(s, SVNC_ERR_AUTH, _("Authentication refused")) :
			fail(s, SVNC_ERR_AUTH, _("Authentication refused"));
}

/* MSRC4Plugin: sem negociação; cada lado manda 27 bytes e cifra tudo, inclusive a versão RFB. */
static svnc_status classic_handshake(svnc_session *s)
{
	uint8_t key[16], hd[MSRC4_HEADER], v[13] = { 0 }, types[255], n, type = 0;
	char *pw = NULL;
	int maj, min;
	svnc_status st;

	if (s->dsm_key ? !msrc4_key_from_file(s->dsm_key, key) : false)
		return fail(s, SVNC_ERR_FATAL, _("Could not read %s as a 128-bit MSRC4Plugin key (rc4.key)"), s->dsm_key);
	if (!s->dsm_key && ((st = ask_password(s, false, &pw)) ||
			    (!msrc4_key_from_password(pw, key) && (st = fail(s, SVNC_ERR_FATAL, _("Could not generate the session keys"))))))
		goto end;
	rc4_init(&s->rc_rx, key, sizeof(key));
	s->rc_tx = s->rc_rx;
	OPENSSL_cleanse(key, sizeof(key));
	s->classic = true;
	s->cipher = "MSRC4 (RC4-128)";
	/* primeiro só 12 bytes: um servidor sem o plugin manda a versão e fica esperando */
	if ((st = do_connect(s)) || (st = rd(s, hd, 12)))
		goto end;
	if (!memcmp(hd, "RFB 003.", 8)) {
		st = fail(s, SVNC_ERR_FATAL, _("The server is not using MSRC4Plugin; connection refused"));
		goto end;
	}
	if ((st = rd(s, hd + 12, sizeof(hd) - 12)))
		goto end;
	RAND_bytes(hd, sizeof(hd));
	if ((st = wr(s, hd, sizeof(hd))))
		goto end;
	s->encrypted = true;
	if ((st = rd(s, v, 12)))
		goto end;
	if (sscanf((char *)v, "RFB %3d.%3d\n", &maj, &min) != 2 || maj != 3) {
		st = s->dsm_key ? fail(s, SVNC_ERR_FATAL, _("The MSRC4 key does not match the server, or it uses another DSM plugin")) :
				  fail(s, SVNC_ERR_AUTH, _("Wrong password, or the server uses a key file or another DSM plugin"));
		goto end;
	}
	logmsg(s, _("MSRC4Plugin: weak encryption (RC4), server identity not verified"));
	/* 3.4, 3.6, 3.14 e 3.16 são variantes antigas do UltraVNC sobre o RFB 3.3 */
	bool list = min == 7 || min == 8;
	uint8_t hello[13];
	snprintf((char *)hello, sizeof(hello), "RFB 003.%03d\n", list ? min : 3);
	if ((st = wr(s, hello, 12)))
		goto end;
	if (list) {
		if ((st = rd(s, &n, 1)))
			goto end;
		if (!n) {
			st = read_reason(s, SVNC_ERR_FATAL, _("The server refused the connection before authentication"));
			goto end;
		}
		if ((st = rd(s, types, n)))
			goto end;
		for (int i = 0; i < n; i++)
			if (types[i] == 2 || (types[i] == 1 && !type))
				type = types[i];
		if (type && (st = wr(s, (uint8_t[]){ type }, 1)))
			goto end;
	} else {
		if ((st = rd(s, types, 4)))
			goto end;
		if (!(types[0] | types[1] | types[2]))
			type = types[3];
		if (!type) {
			st = read_reason(s, SVNC_ERR_FATAL, _("The server refused the connection before authentication"));
			goto end;
		}
	}
	if (type == 2) {
		uint8_t ch[16];
		if ((st = rd(s, ch, 16)) || (!pw && (st = ask_password(s, false, &pw))))
			goto end;
		if (!vnc_auth_response(pw, ch)) {
			st = fail(s, SVNC_ERR_FATAL, _("Could not encrypt data"));
			goto end;
		}
		if ((st = wr(s, ch, 16)) || (st = auth_result(s, min == 8)))
			goto end;
	} else if (type == 1) {
		st = min == 8 ? auth_result(s, true) : SVNC_OK;
	} else {
		st = fail(s, SVNC_ERR_FATAL, _("With MSRC4Plugin only VNC password authentication is supported"));
	}
end:
	OPENSSL_cleanse(key, sizeof(key));
	wipe(pw);
	return st;
}

svnc_status svnc_handshake(svnc_session *s)
{
	if (s->want_cipher && !strcmp(s->want_cipher, "MSRC4"))
		return classic_handshake(s);

	uint8_t v[13] = { 0 }, n, types[255], scheme = 0, r[4];
	svnc_status st;
	bool plugin = false;

	if ((st = do_connect(s)) || (st = rd(s, v, 12)))
		return st;
	int maj, min;
	if (sscanf((char *)v, "RFB %3d.%3d\n", &maj, &min) != 2)
		return fail(s, SVNC_ERR_FATAL, _("The server did not answer as VNC"));
	if (maj != 3 || min < 7)
		return fail(s, SVNC_ERR_FATAL, _("RFB protocol %d.%d is not supported with SecureVNC (minimum 3.7)"), maj, min);
	/* 3.7 e 3.8 são iguais aqui: o UltraVNC sempre envia o resultado depois de 0x72/0x73 */
	uint8_t hello[13];
	snprintf((char *)hello, sizeof(hello), "RFB 003.%03d\n", min == 7 ? 7 : 8);
	if ((st = wr(s, hello, 12)) || (st = rd(s, &n, 1)))
		return st;
	if (n == 0)
		return read_reason(s, SVNC_ERR_FATAL, _("The server refused the connection before authentication"));
	if ((st = rd(s, types, n)))
		return st;
	for (int i = 0; i < n; i++) {
		if (types[i] == SEC_PLUGIN_NEW)
			scheme = SEC_PLUGIN_NEW;
		else if (types[i] == SEC_PLUGIN_OLD)
			plugin = true;
	}
	if (!scheme && plugin) {
		if (!s->o.allow_legacy_auth)
			return fail(s, SVNC_ERR_FATAL, _("The server only offers the legacy SecureVNC method (0x72). Enable \"Allow legacy SecureVNC mode\" to accept it"));
		scheme = SEC_PLUGIN_OLD;
	}
	if (!scheme) /* nunca cair para conexão sem cifra */
		return fail(s, SVNC_ERR_FATAL, _("The server does not offer SecureVNC; unencrypted connection refused"));
	if ((st = wr(s, &scheme, 1)) || (st = plugin_auth(s, scheme)) || (st = rd(s, r, 4)))
		return st;
	s->encrypted = true; /* 0x72 só passa a cifrar depois do resultado */
	uint32_t res = (uint32_t)r[0] << 24 | r[1] << 16 | r[2] << 8 | r[3];
	switch (res) {
	case AUTH_OK:
		return SVNC_OK;
	case AUTH_CONTINUE:
		s->more_auth = true;
		logmsg(s, _("SecureVNC: channel ready; the server requests additional authentication"));
		return SVNC_OK;
	case AUTH_FAILED:
		return read_reason(s, SVNC_ERR_AUTH, _("Authentication refused"));
	case AUTH_TOO_MANY:
		return fail(s, SVNC_ERR_FATAL, _("Too many authentication attempts; wait and try again"));
	default:
		return fail(s, SVNC_ERR_FATAL, _("Unexpected authentication result (0x%08x)"), res);
	}
}

/* ---- ponte: processo local (RFB comum) <-> servidor (cifrado) ---- */

#define CHUNK 65536
typedef struct { uint8_t b[CHUNK + DSM_SLACK]; size_t off, len; dsm_filter f; } pipebuf;
typedef struct { svnc_session *s; int local; pipebuf up, down; } bridge;

/* 1 = ok, 0 = fim ou erro */
static int fill(int fd, pipebuf *p, svnc_session *s, bool down)
{
	long r = recv(fd, p->b, CHUNK, 0);
	if (r < 0)
		return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
	if (r == 0 || (down && !decrypt(s, p->b, (size_t)r)))
		return 0;
	if (s->classic && (r = down ? dsm_filter_server(&p->f, p->b, (size_t)r) :
				      dsm_filter_client(&p->f, p->b, (size_t)r)) < 0)
		return 0;
	if (!down && !encrypt(s, p->b, (size_t)r))
		return 0;
	p->off = 0;
	p->len = (size_t)r;
	return 1;
}

static int drain(int fd, pipebuf *p)
{
	ssize_t r = send(fd, p->b + p->off, p->len, MSG_NOSIGNAL);
	if (r < 0)
		return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
	p->off += (size_t)r;
	p->len -= (size_t)r;
	return 1;
}

static bool local_io(int fd, bool out, uint8_t *b, size_t n)
{
	while (n) {
		struct pollfd p = { fd, out ? POLLOUT : POLLIN, 0 };
		if (poll(&p, 1, 30000) <= 0)
			return false;
		ssize_t r = out ? send(fd, b, n, MSG_NOSIGNAL) : recv(fd, b, n, 0);
		if (r <= 0) {
			if (r < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			return false;
		}
		b += r;
		n -= (size_t)r;
	}
	return true;
}

static void *bridge_main(void *arg)
{
	bridge *b = arg;
	svnc_session *s = b->s;
	uint8_t m[12], one[2] = { 1, 1 }, zero[4] = { 0 };

	memcpy(m, "RFB 003.008\n", 12);
	if (!local_io(b->local, true, m, 12) || !local_io(b->local, false, m, 12))
		goto end;
	/* Autenticado: anuncia "None" ao cliente local, que está no mesmo processo.
	 * Se o servidor pediu outra etapa, a lista dele segue direto ao cliente. */
	if (!s->more_auth && (!local_io(b->local, true, one, 2) || !local_io(b->local, false, m, 1) ||
			      !local_io(b->local, true, zero, 4)))
		goto end;
	for (;;) {
		struct pollfd p[2] = {
			{ s->fd, (short)((b->down.len ? 0 : POLLIN) | (b->up.len ? POLLOUT : 0)), 0 },
			{ b->local, (short)((b->up.len ? 0 : POLLIN) | (b->down.len ? POLLOUT : 0)), 0 },
		};
		if (poll(p, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if ((p[0].revents & (POLLERR | POLLNVAL)) || (p[1].revents & (POLLERR | POLLNVAL)))
			break;
		/* POLLHUP local: o cliente fechou e nada mais pode ser entregue a ele */
		if ((p[1].revents & POLLHUP) && !(p[1].revents & POLLIN))
			break;
		if ((p[0].revents & POLLOUT) && !drain(s->fd, &b->up))
			break;
		if ((p[1].revents & POLLOUT) && !drain(b->local, &b->down))
			break;
		if (!b->down.len && (p[0].revents & (POLLIN | POLLHUP)) && !fill(s->fd, &b->down, s, true))
			break;
		if (!b->up.len && (p[1].revents & POLLIN) && !fill(b->local, &b->up, s, false))
			break;
	}
end:
	close(b->local);
	svnc_free(s);
	OPENSSL_cleanse(b, sizeof(*b));
	free(b);
	return NULL;
}

int svnc_start_bridge(svnc_session *s)
{
	int sv[2];
	pthread_t t;
	pthread_attr_t a;
	sigset_t all, old;

	/* A ponte vive além desta chamada: nada do chamador pode ser usado depois. */
	bridge *b = calloc(1, sizeof(*b));
	if (!b || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv)) {
		free(b);
		fail(s, SVNC_ERR_FATAL, _("Could not create the local bridge"));
		return -1;
	}
	b->local = sv[1];
	dsm_filter_init(&b->down.f, true);
	dsm_filter_init(&b->up.f, false);
	if (!(b->s = malloc(sizeof(*s))))
		goto bad;
	*b->s = *s;
	b->s->host = b->s->want_fp = b->s->client_key = b->s->want_cipher = b->s->dsm_key = NULL;
	memset(&b->s->o, 0, sizeof(b->s->o));
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	int e = pthread_create(&t, &a, bridge_main, b);
	pthread_attr_destroy(&a);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (e)
		goto bad;
	s->fd = -1; /* agora pertencem à ponte */
	memset(&s->rx, 0, sizeof(s->rx));
	memset(&s->tx, 0, sizeof(s->tx));
	return sv[0];
bad:
	free(b->s);
	free(b);
	close(sv[0]);
	close(sv[1]);
	fail(s, SVNC_ERR_FATAL, _("Could not start the local bridge"));
	return -1;
}
