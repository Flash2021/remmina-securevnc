/* Formato do MSRC4Plugin conforme o código do UltraVNC (DSMPlugin/MSRC4Plugin).
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "dsm_classic.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

/* RC4 próprio: no OpenSSL 3 ele fica no provedor "legacy", nem sempre instalado. */
void rc4_init(rc4_state *r, const uint8_t *key, size_t n)
{
	uint8_t j = 0, t;
	for (int i = 0; i < 256; i++)
		r->s[i] = (uint8_t)i;
	for (int i = 0; i < 256; i++) {
		j = (uint8_t)(j + r->s[i] + key[(size_t)i % n]);
		t = r->s[i]; r->s[i] = r->s[j]; r->s[j] = t;
	}
	r->i = r->j = 0;
}

void rc4_apply(rc4_state *r, uint8_t *buf, size_t n)
{
	while (n--) {
		uint8_t a = r->s[++r->i], b;
		r->j = (uint8_t)(r->j + a);
		b = r->s[r->j];
		r->s[r->i] = b;
		r->s[r->j] = a;
		*buf++ ^= r->s[(uint8_t)(a + b)];
	}
}

/* rc4.key: "128-bit" | u32 76 | SIMPLEBLOB (12 bytes de cabeçalho + 64 com a chave invertida) */
bool msrc4_key_from_file(const char *path, uint8_t key[16])
{
	uint8_t b[88];
	FILE *f = fopen(path, "rb");
	if (!f)
		return false;
	size_t n = fread(b, 1, sizeof(b), f);
	fclose(f);
	static const uint8_t blob[12] = { 1, 2, 0, 0, 0x01, 0x68, 0, 0, 0, 0xa4, 0, 0 };
	bool ok = n == 87 && (!memcmp(b, "128-bit", 7) || !memcmp(b, "128 bit", 7)) &&
		  b[7] == 76 && !b[8] && !b[9] && !b[10] && !memcmp(b + 11, blob, sizeof(blob));
	if (ok)
		for (int i = 0; i < 16; i++)
			key[i] = b[23 + 15 - i];
	OPENSSL_cleanse(b, sizeof(b));
	return ok;
}

bool msrc4_key_from_password(const char *pw, uint8_t key[16])
{
	return EVP_Digest(pw, strnlen(pw, 8), key, NULL, EVP_md5(), NULL) == 1; /* o servidor só guarda 8 */
}

bool vnc_auth_response(const char *pw, uint8_t ch[16])
{
	uint8_t k[24] = { 0 };
	int n = 0;
	for (size_t i = 0, l = strnlen(pw, 8); i < l; i++)
		for (int b = 0; b < 8; b++)
			if ((uint8_t)pw[i] >> b & 1)
				k[i] |= (uint8_t)(0x80 >> b);
	memcpy(k + 8, k, 8); /* 3DES com chaves iguais = DES simples, que o OpenSSL 3 não traz por padrão */
	memcpy(k + 16, k, 8);
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	bool ok = c && EVP_EncryptInit_ex(c, EVP_des_ede3_ecb(), NULL, k, NULL) &&
		  EVP_CIPHER_CTX_set_padding(c, 0) && EVP_EncryptUpdate(c, ch, &n, ch, 16) && n == 16;
	EVP_CIPHER_CTX_free(c);
	OPENSSL_cleanse(k, sizeof(k));
	return ok;
}

/* ---- filtro RFB ---- */

enum { INIT, TYPE, MSG, RECT, RECT_SIZE, CLIENT_INIT, CLIENT_MSG };

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static unsigned be16(const uint8_t *p) { return (unsigned)(p[0] << 8 | p[1]); }

void dsm_filter_init(dsm_filter *f, bool from_server)
{
	memset(f, 0, sizeof(*f));
	f->state = from_server ? INIT : CLIENT_INIT;
	f->need = from_server ? 24 : 1;
}

/* Pede que o cabeçalho tenha n bytes; true quando já tem. */
static bool want(dsm_filter *f, size_t n)
{
	f->need = n;
	return f->have >= n;
}

/* Cabeçalho completo: quantos bytes de h emitir (-1 = erro). h só é esvaziado se *done. */
static long server_header(dsm_filter *f, bool *done)
{
	uint8_t *h = f->h;
	long out = (long)f->have;
	uint32_t l;
	*done = false;
	switch (f->state) {
	case INIT:
		l = be32(h + 20);
		if (l > 1 << 16)
			return -1;
		f->pass = l;
		break;
	case TYPE: /* toda mensagem vem precedida de uma cópia do seu tipo */
		if (h[0] != h[1])
			return -1;
		f->have = f->need = 1;
		f->state = MSG;
		return 0;
	case MSG:
		switch (h[0]) {
		case 0:
			if (!want(f, 4))
				return 0;
			f->rects = be16(h + 2);
			if (f->rects) {
				f->state = RECT;
				f->need = 12;
				*done = true;
				return out;
			}
			break;
		case 1:
			if (!want(f, 6))
				return 0;
			f->pass = 6u * be16(h + 4);
			break;
		case 2:
			break;
		case 3:
			if (!want(f, 8))
				return 0;
			l = be32(h + 4);
			f->pass = l >> 31 ? 0u - l : l; /* negativo: área de transferência estendida */
			break;
		case 4: /* ResizeFrameBuffer do UltraVNC */
			if (!want(f, 6))
				return 0;
			break;
		case 13: /* KeepAlive: a LibVNCClient não conhece */
			out = 0;
			break;
		default:
			return -1;
		}
		break;
	case RECT:
		switch ((int32_t)be32(h + 8)) {
		case 0: case 5: case 16:
			f->state = RECT_SIZE; /* mantém o cabeçalho e espera o tamanho */
			f->need = 16;
			return 0;
		case 1:
			f->pass = 4;
			break;
		case -223: case -232:
			break;
		default:
			return -1;
		}
		goto next_rect;
	case RECT_SIZE:
		f->pass = be32(h + 12);
		if (f->pass > 1u << 30)
			return -1;
		out = 12;
next_rect:
		*done = true;
		f->state = --f->rects ? RECT : TYPE;
		f->need = f->rects ? 12 : 2;
		return out;
	}
	*done = true;
	f->state = TYPE;
	f->need = 2;
	return out;
}

static long client_header(dsm_filter *f, bool *done)
{
	uint8_t *h = f->h;
	size_t n, out;
	uint32_t l;
	*done = false;
	if (f->state == CLIENT_INIT) {
		f->state = CLIENT_MSG;
		f->need = 1;
		*done = true;
		return 1;
	}
	switch (h[0]) {
	case 0: n = 20; break;
	case 2: n = 4; break;
	case 3: n = 10; break;
	case 4: case 6: case 11: n = 8; break;
	case 5: case 10: n = 6; break;
	case 8: case 9: case 15: case 250: n = 4; break;
	default: return -1;
	}
	if (!want(f, n))
		return 0;
	out = f->have;
	if (h[0] == 2) {
		unsigned c = be16(h + 2), k = 0;
		if (4 + 4 * (size_t)c >= sizeof(f->h))
			return -1;
		if (!want(f, 4 + 4 * (size_t)c))
			return 0;
		for (unsigned i = 0; i < c; i++) {
			int32_t e = (int32_t)be32(h + 4 + 4 * i);
			if (e == 0 || e == 1 || e == 5 || e == 16 || e == -223 || e == -232 ||
			    (e >= -32 && e <= -23) || (e >= -256 && e <= -247))
				memmove(h + 4 + 4 * k++, h + 4 + 4 * i, 4);
		}
		h[2] = (uint8_t)(k >> 8);
		h[3] = (uint8_t)k;
		out = 4 + 4 * (size_t)k;
	} else if (h[0] == 6) {
		l = be32(h + 4);
		f->pass = l >> 31 ? 0u - l : l;
	} else if (h[0] == 11) {
		l = be32(h + 4);
		f->pass = l >= 0xfffffffdu ? 0 : l; /* abrir, fechar, encerrar */
	}
	f->need = 1;
	*done = true;
	memmove(h + 1, h, out); /* cópia do tipo na frente */
	return (long)out + 1;
}

static long run(dsm_filter *f, uint8_t *buf, size_t n, long (*header)(dsm_filter *, bool *))
{
	size_t in = 0, out = 0;
	while (in < n) {
		if (f->pass) {
			size_t k = n - in < f->pass ? n - in : (size_t)f->pass;
			memmove(buf + out, buf + in, k);
			in += k;
			out += k;
			f->pass -= k;
			continue;
		}
		f->h[f->have++] = buf[in++];
		while (f->have == f->need) {
			bool done;
			long r = header(f, &done);
			if (r < 0)
				return -1;
			if (!done)
				continue; /* precisa de mais bytes; need aumentou */
			/* cada byte de h entrou antes: se veio de chamadas anteriores, pode não caber */
			if (out + (size_t)r > in) {
				memmove(buf + out + r, buf + in, n - in);
				n += out + (size_t)r - in;
				in = out + (size_t)r;
			}
			memcpy(buf + out, f->h, (size_t)r);
			out += (size_t)r;
			f->have = 0;
			break;
		}
	}
	return (long)out;
}

long dsm_filter_server(dsm_filter *f, uint8_t *buf, size_t n) { return run(f, buf, n, server_header); }
long dsm_filter_client(dsm_filter *f, uint8_t *buf, size_t n) { return run(f, buf, n, client_header); }
