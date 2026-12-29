/* svnc-test: autentica por SecureVNC e valida o canal, sem interface gráfica.
 * A senha vem do terminal ou, com --password-stdin, da entrada padrão; nunca da linha de comando.
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "securevnc.h"
#include <getopt.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static bool from_stdin;
static char *password(void *u, bool phrase)
{
	(void)u;
	char *l = NULL;
	size_t cap = 0;
	struct termios t, q;
	bool tty = !from_stdin && tcgetattr(0, &t) == 0;
	if (tty) {
		fprintf(stderr, phrase ? "Passphrase: " : "VNC password: ");
		q = t;
		q.c_lflag &= ~(tcflag_t)ECHO;
		tcsetattr(0, TCSAFLUSH, &q);
	}
	ssize_t n = getline(&l, &cap, stdin);
	if (tty) {
		tcsetattr(0, TCSAFLUSH, &t);
		fputc('\n', stderr);
	}
	if (n < 0) {
		free(l);
		return NULL;
	}
	l[strcspn(l, "\r\n")] = 0;
	return l;
}
static void logit(void *u, const char *m) { (void)u; fprintf(stderr, "%s\n", m); }

static int io(int fd, int out, void *b, size_t n)
{
	uint8_t *p = b;
	while (n) {
		struct pollfd f = { fd, out ? POLLOUT : POLLIN, 0 };
		if (poll(&f, 1, 15000) <= 0)
			return 0;
		ssize_t r = out ? write(fd, p, n) : read(fd, p, n);
		if (r <= 0)
			return 0;
		p += r;
		n -= (size_t)r;
	}
	return 1;
}

int main(int argc, char **argv)
{
	svnc_options o = { .port = 5900, .timeout_s = 30, .get_password = password, .log = logit };
	static const struct option lo[] = { { "host", 1, 0, 'h' }, { "port", 1, 0, 'p' }, { "fingerprint", 1, 0, 'f' },
		{ "client-key", 1, 0, 'k' }, { "allow-legacy", 0, 0, 'l' }, { "password-stdin", 0, 0, 's' }, { "cipher", 1, 0, 'c' }, { "dsm-key", 1, 0, 'd' }, { 0 } };
	int c;
	while ((c = getopt_long(argc, argv, "h:p:f:k:c:d:ls", lo, NULL)) != -1)
		switch (c) {
		case 'h': o.host = optarg; break;
		case 'p': o.port = atoi(optarg); break;
		case 'f': o.fingerprint = optarg; break;
		case 'k': o.client_key = optarg; break;
		case 'd': o.dsm_key = optarg; break;
		case 'c': o.cipher = optarg; break;
		case 'l': o.allow_legacy_auth = true; break;
		case 's': from_stdin = true; break;
		default: return 2;
		}
	if (!o.host) {
		fprintf(stderr, "usage: %s --host IP [--port 5900] [--cipher AES-256-OFB|MSRC4] [--dsm-key rc4.key] [--fingerprint SHA256] [--client-key FILE] [--allow-legacy] [--password-stdin]\n", argv[0]);
		return 2;
	}
	svnc_session *s = svnc_new(&o);
	svnc_status st = svnc_handshake(s);
	if (st) {
		fprintf(stderr, "ERROR: %s\n", svnc_error(s));
		svnc_free(s);
		return 10 + st;
	}
	printf("Authenticated. Cipher: %s\n", svnc_cipher(s));
	int fd = svnc_start_bridge(s);
	svnc_free(s);
	uint8_t b[64], *px;
	/* A partir daqui é RFB comum pela ponte. */
	if (fd < 0 || !io(fd, 0, b, 12) || !io(fd, 1, b, 12) || !io(fd, 0, b, 1) || !io(fd, 0, b + 1, b[0]) )
		return 1;
	if (b[0] != 1 || b[1] != 1) {
		printf("Encrypted channel OK; the server requests another authentication (MS-Logon). Use Remmina.\n");
		return 0;
	}
	b[0] = 1;
	if (!io(fd, 1, b, 1) || !io(fd, 0, b, 4) || !io(fd, 1, (uint8_t[]){ 1 }, 1) || !io(fd, 0, b, 24)) {
		fprintf(stderr, "ERROR: session closed before ServerInit\n");
		return 1;
	}
	unsigned w = b[0] << 8 | b[1], h = b[2] << 8 | b[3], bpp = b[4];
	uint32_t n = (uint32_t)b[20] << 24 | b[21] << 16 | b[22] << 8 | b[23];
	char name[256] = { 0 };
	if (n > 255 || !io(fd, 0, name, n)) {
		fprintf(stderr, "ERROR: invalid ServerInit (corrupted channel?)\n");
		return 1;
	}
	printf("Valid session: \"%s\" %ux%u %u bpp\n", name, w, h, bpp);
	/* Pede a tela inteira em Raw: prova o canal com volume nos dois sentidos. */
	uint8_t enc[8] = { 2, 0, 0, 1, 0, 0, 0, 0 };
	uint8_t req[10] = { 3, 0, 0, 0, 0, 0, (uint8_t)(w >> 8), (uint8_t)w, (uint8_t)(h >> 8), (uint8_t)h };
	size_t got = 0, want = (size_t)w * h * (bpp / 8);
	if (!io(fd, 1, enc, 8) || !io(fd, 1, req, 10))
		return 1;
	while (got < want) {
		if (!io(fd, 0, b, 1))
			break;
		if (b[0] != 0) {
			printf("Message %u before the image; channel is fine, image test skipped.\n", b[0]);
			return 0;
		}
		if (!io(fd, 0, b, 3))
			break;
		unsigned rects = b[1] << 8 | b[2];
		while (rects--) {
			if (!io(fd, 0, b, 12) || b[8] | b[9] | b[10] | b[11])
				goto bad;
			size_t sz = (size_t)(b[4] << 8 | b[5]) * (b[6] << 8 | b[7]) * (bpp / 8);
			if (!(px = malloc(sz ? sz : 1)))
				return 1;
			int ok = io(fd, 0, px, sz);
			free(px);
			if (!ok)
				goto bad;
			got += sz;
		}
	}
	if (got >= want) {
		printf("Full image received: %zu bytes decrypted.\n", got);
		close(fd);
		return 0;
	}
bad:
	fprintf(stderr, "ERROR: invalid image data after %zu bytes\n", got);
	return 1;
}
