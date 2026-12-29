/* Criptografia do SecureVNCPlugin (interface "integrada" usada por 0x72/0x73).
 * Formato levantado do SecureVNCPlugin64.dsm 2.6 e conferido contra ele; ver docs/PROTOCOLO.md.
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "svnc_crypto.h"
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <libintl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define _(s) dgettext(SVNC_DOMAIN, s)
#define SALT_LEN 8
#define IV_LEN 16
#define HASH_LEN 20
#define PBKDF2_ITER 0x1001

/* Constante embutida no plugin e igual em todas as instalações: não autentica o servidor. */
static const uint8_t default_pass[32] = {
	0x69, 0xf4, 0xa4, 0x7c, 0xf8, 0xf1, 0xa6, 0x11, 0xc1, 0x05, 0x81, 0xc4, 0x95, 0x49, 0xaf, 0x4e,
	0xb9, 0x55, 0x22, 0x69, 0x2f, 0x68, 0x32, 0xf4, 0xd5, 0x64, 0x5d, 0xf5, 0xe2, 0x37, 0x02, 0x70
};

typedef struct { const uint8_t *p, *end; } reader;

static const uint8_t *take(reader *r, size_t n)
{
	if ((size_t)(r->end - r->p) < n)
		return NULL;
	const uint8_t *q = r->p;
	r->p += n;
	return q;
}
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

bool svnc_challenge_parse(const uint8_t *data, size_t n, svnc_challenge *c, char *err, size_t errlen)
{
	reader r = { data, data + n };
	const uint8_t *q;

	memset(c, 0, sizeof(*c));
	if (!(q = take(&r, 2)))
		goto shortmsg;
	if (q[0] != 1) {
		snprintf(err, errlen, _("Unknown DSM plugin (id %u); this client only speaks SecureVNC"), q[0]);
		return false;
	}
	if (q[1] > 3) {
		snprintf(err, errlen, _("SecureVNC protocol version %u is not supported"), q[1]);
		return false;
	}
	if (!(q = take(&r, 4)))
		goto shortmsg;
	uint32_t idlen = le32(q);                 /* identificação do servidor (sem uso) */
	if (idlen > 0x7fffffffu)
		idlen = 0;                        /* o plugin trata tamanho <= 0 como vazio */
	if (!take(&r, idlen) || !(q = take(&r, 4)))
		goto shortmsg;
	c->flags = le32(q);
	if (!(q = take(&r, 2)))
		goto shortmsg;
	size_t alen = le16(q);
	if (alen >= sizeof(c->auth_id) - 1) {
		snprintf(err, errlen, _("Invalid SecureVNC challenge"));
		return false;
	}
	if (!(q = take(&r, alen)))
		goto shortmsg;
	memcpy(c->auth_id, q, alen);
	if (c->flags & SVNC_F_WEAK_WRAP) {
		snprintf(err, errlen, _("The server uses the weak 56-bit key option, which is not supported"));
		return false;
	}
	if (!(c->salt = take(&r, SALT_LEN)) || !(c->iv = take(&r, IV_LEN)) || !(q = take(&r, 2)))
		goto shortmsg;
	c->wrapped_len = le16(q);
	if (!c->wrapped_len || !(c->wrapped = take(&r, c->wrapped_len)) || !(c->hash = take(&r, HASH_LEN)))
		goto shortmsg;
	return true;
shortmsg:
	snprintf(err, errlen, _("Truncated SecureVNC challenge"));
	return false;
}

static bool sha1_2(const void *a, size_t an, const void *b, size_t bn, uint8_t out[HASH_LEN])
{
	EVP_MD_CTX *m = EVP_MD_CTX_new();
	bool ok = m && EVP_DigestInit_ex(m, EVP_sha1(), NULL) && EVP_DigestUpdate(m, a, an) &&
		  EVP_DigestUpdate(m, b, bn) && EVP_DigestFinal_ex(m, out, NULL);
	EVP_MD_CTX_free(m);
	return ok;
}

svnc_unwrap svnc_challenge_unwrap(const svnc_challenge *c, const char *pass, uint8_t **der, size_t *der_len)
{
	const uint8_t *pw = pass && *pass ? (const uint8_t *)pass : default_pass;
	int pwlen = pass && *pass ? (int)strlen(pass) : (int)sizeof(default_pass);
	uint8_t key[32], h[HASH_LEN];
	int n = 0;
	svnc_unwrap rc = SVNC_UNWRAP_ERROR;
	uint8_t *out = malloc(c->wrapped_len);
	EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();

	if (!out || !x)
		goto end;
	if (c->flags & SVNC_F_NEW_KEY) {
		if (!PKCS5_PBKDF2_HMAC_SHA1((const char *)pw, pwlen, c->salt, SALT_LEN, PBKDF2_ITER, 32, key))
			goto end;
	} else if (!EVP_BytesToKey(EVP_aes_256_ofb(), EVP_sha1(), c->salt, pw, pwlen, 11, key, NULL)) {
		goto end;
	}
	if (!EVP_DecryptInit_ex(x, EVP_aes_256_ofb(), NULL, key, c->iv) ||
	    !EVP_DecryptUpdate(x, out, &n, c->wrapped, (int)c->wrapped_len) ||
	    !sha1_2(c->salt, SALT_LEN, out, c->wrapped_len, h))
		goto end;
	if (CRYPTO_memcmp(h, c->hash, HASH_LEN)) {
		rc = SVNC_UNWRAP_BAD_PASSWORD;
		goto end;
	}
	*der = out;
	*der_len = c->wrapped_len;
	out = NULL;
	rc = SVNC_UNWRAP_OK;
end:
	OPENSSL_cleanse(key, sizeof(key));
	EVP_CIPHER_CTX_free(x);
	free(out);
	return rc;
}

/* Mesma preferência do plugin: maior chave primeiro; em cada tamanho 3AES, CFB8, OFB. */
static const struct { uint32_t bits; const char *name; } ciphers[] = {
	{ SVNC_F_KEY256 | SVNC_F_3AES_CFB8, "3AES-256-CFB8" }, { SVNC_F_KEY256 | SVNC_F_AES_CFB8, "AES-256-CFB8" },
	{ SVNC_F_KEY256 | SVNC_F_AES_OFB, "AES-256-OFB" },     { SVNC_F_KEY192 | SVNC_F_3AES_CFB8, "3AES-192-CFB8" },
	{ SVNC_F_KEY192 | SVNC_F_AES_CFB8, "AES-192-CFB8" },   { SVNC_F_KEY192 | SVNC_F_AES_OFB, "AES-192-OFB" },
	{ SVNC_F_KEY128 | SVNC_F_3AES_CFB8, "3AES-128-CFB8" }, { SVNC_F_KEY128 | SVNC_F_AES_CFB8, "AES-128-CFB8" },
	{ SVNC_F_KEY128 | SVNC_F_AES_OFB, "AES-128-OFB" },
};
#define N_CIPHERS (sizeof(ciphers) / sizeof(ciphers[0]))

/* NULL se o servidor não oferece a cifra i */
static const char *offered_name(uint32_t flags, size_t i)
{
	if ((flags & ciphers[i].bits) != ciphers[i].bits)
		return NULL;
	/* sem a derivação nova o plugin aplica um único AES: não chamar de 3AES */
	bool single = (ciphers[i].bits & SVNC_F_3AES_CFB8) && !(flags & SVNC_F_NEW_KEY);
	return ciphers[i].name + (single ? 1 : 0);
}

uint32_t svnc_select_cipher(uint32_t flags, const char *want, const char **name)
{
	for (size_t i = 0; i < N_CIPHERS; i++) {
		const char *n = offered_name(flags, i);
		if (n && (!want || !strcmp(want, n))) {
			*name = n;
			return ciphers[i].bits;
		}
	}
	return 0;
}

bool svnc_list_ciphers(uint32_t flags, char *out, size_t n)
{
	size_t len = 0;
	out[0] = 0;
	for (size_t i = 0; i < N_CIPHERS && len < n; i++) {
		const char *c = offered_name(flags, i);
		if (c && !strstr(out, c))
			len += (size_t)snprintf(out + len, n - len, "%s%s", len ? ", " : "", c);
	}
	return len > 0;
}

static const EVP_CIPHER *cipher_of(uint32_t sel, int *klen)
{
	bool ofb = sel & SVNC_F_AES_OFB;
	if (sel & SVNC_F_KEY256) {
		*klen = 32;
		return ofb ? EVP_aes_256_ofb() : EVP_aes_256_cfb8();
	}
	if (sel & SVNC_F_KEY192) {
		*klen = 24;
		return ofb ? EVP_aes_192_ofb() : EVP_aes_192_cfb8();
	}
	*klen = 16;
	return ofb ? EVP_aes_128_ofb() : EVP_aes_128_cfb8();
}

static bool stage(svnc_stream *s, int i, const EVP_CIPHER *c, const uint8_t *k, const uint8_t *iv, int enc)
{
	s->st[i] = EVP_CIPHER_CTX_new();
	if (i >= s->n)
		s->n = i + 1;
	return s->st[i] && EVP_CipherInit_ex(s->st[i], c, NULL, k, iv, enc);
}

static bool setup_streams(uint32_t flags, uint32_t sel, const uint8_t *sec, int n, svnc_stream *rx, svnc_stream *tx)
{
	uint8_t k[6][32];
	static const uint8_t zero_iv[IV_LEN];
	int klen;
	const EVP_CIPHER *c = cipher_of(sel, &klen);
	bool ok = true;

	if (!(flags & SVNC_F_NEW_KEY)) {
		/* formato antigo: o segredo são as duas chaves, IV zero */
		return stage(rx, 0, c, sec, zero_iv, 0) && stage(tx, 0, c, sec + klen, zero_iv, 1);
	}
	bool triple = sel & SVNC_F_3AES_CFB8;
	int nk = triple ? 6 : 2, body = n - IV_LEN, part = body / nk;
	const uint8_t *iv = sec + body;
	for (int i = 0; i < nk && ok; i++)
		ok = PKCS5_PBKDF2_HMAC_SHA1((const char *)sec + i * part, part, NULL, 0, PBKDF2_ITER, klen, k[i]);
	if (ok && !triple) {
		ok = stage(rx, 0, c, k[0], iv, 0) && stage(tx, 0, c, k[1], iv, 1);
	} else if (ok) {
		/* EDE: servidor->cliente usa k0,k2,k4; cliente->servidor usa k1,k3,k5 */
		ok = stage(rx, 0, c, k[4], iv, 0) && stage(rx, 1, c, k[2], iv, 1) && stage(rx, 2, c, k[0], iv, 0) &&
		     stage(tx, 0, c, k[1], iv, 1) && stage(tx, 1, c, k[3], iv, 0) && stage(tx, 2, c, k[5], iv, 1);
	}
	OPENSSL_cleanse(k, sizeof(k));
	return ok;
}

static bool sign_client(EVP_PKEY *key, const uint8_t *der, size_t der_len, const uint8_t *sec, size_t n,
			uint8_t **sig, size_t *sig_len)
{
	uint8_t h[HASH_LEN];
	EVP_PKEY_CTX *x = EVP_PKEY_CTX_new(key, NULL);
	bool ok = x && sha1_2(der, der_len, sec, n, h) && EVP_PKEY_sign_init(x) > 0 &&
		  EVP_PKEY_CTX_set_rsa_padding(x, RSA_PKCS1_PADDING) > 0 &&
		  EVP_PKEY_CTX_set_signature_md(x, EVP_sha1()) > 0 &&
		  EVP_PKEY_sign(x, NULL, sig_len, h, sizeof(h)) > 0 && (*sig = malloc(*sig_len)) &&
		  EVP_PKEY_sign(x, *sig, sig_len, h, sizeof(h)) > 0;
	EVP_PKEY_CTX_free(x);
	return ok;
}

bool svnc_build_response(const svnc_challenge *c, const uint8_t *der, size_t der_len, EVP_PKEY *server,
			 EVP_PKEY *client, uint32_t sel, svnc_stream *rx, svnc_stream *tx,
			 uint8_t **resp, size_t *resp_len, char *err, size_t errlen)
{
	int rsa = EVP_PKEY_get_size(server), klen, n;
	uint8_t *sec = NULL, *sig = NULL, *out = NULL;
	size_t ct = (size_t)rsa, sig_len = 0;
	bool ok = false;
	EVP_PKEY_CTX *x = NULL;

	cipher_of(sel, &klen);
	n = c->flags & SVNC_F_NEW_KEY ? rsa - 12 : 2 * klen;
	if (rsa > 2048 || n > rsa - 11 || n < IV_LEN + 48) {
		snprintf(err, errlen, _("Invalid server RSA key size"));
		return false;
	}
	sec = malloc((size_t)n);
	if (!sec || RAND_priv_bytes(sec, n) != 1 || !setup_streams(c->flags, sel, sec, n, rx, tx)) {
		snprintf(err, errlen, _("Could not generate the session keys"));
		goto end;
	}
	if (c->flags & SVNC_F_CLIENT_AUTH) {
		if (!client) {
			snprintf(err, errlen, _("The server requires the client key \"%s_Viewer_ClientAuth.pkey\""), c->auth_id);
			goto end;
		}
		if (!sign_client(client, der, der_len, sec, (size_t)n, &sig, &sig_len) || sig_len > 0xffff) {
			snprintf(err, errlen, _("Could not sign with the client key"));
			goto end;
		}
	}
	out = malloc(4 + 2 + (size_t)rsa + 2 + sig_len);
	x = EVP_PKEY_CTX_new(server, NULL);
	if (!out || !x || EVP_PKEY_encrypt_init(x) <= 0 || EVP_PKEY_CTX_set_rsa_padding(x, RSA_PKCS1_PADDING) <= 0 ||
	    EVP_PKEY_encrypt(x, out + 6, &ct, sec, (size_t)n) <= 0) {
		snprintf(err, errlen, _("Could not encrypt the session key"));
		goto end;
	}
	for (int i = 0; i < 4; i++)
		out[i] = (uint8_t)(sel >> 8 * i);
	out[4] = (uint8_t)ct;
	out[5] = (uint8_t)(ct >> 8);
	out[6 + ct] = (uint8_t)sig_len;
	out[7 + ct] = (uint8_t)(sig_len >> 8);
	if (sig_len)
		memcpy(out + 8 + ct, sig, sig_len);
	*resp = out;
	*resp_len = 8 + ct + sig_len;
	out = NULL;
	ok = true;
end:
	EVP_PKEY_CTX_free(x);
	if (sec)
		OPENSSL_cleanse(sec, (size_t)n);
	free(sec);
	free(sig);
	free(out);
	return ok;
}

bool svnc_stream_apply(svnc_stream *s, uint8_t *buf, size_t n)
{
	int o;
	for (int i = 0; i < s->n; i++)
		if (!EVP_CipherUpdate(s->st[i], buf, &o, buf, (int)n) || (size_t)o != n)
			return false;
	return s->n > 0;
}

void svnc_stream_free(svnc_stream *s)
{
	for (int i = 0; i < s->n; i++)
		EVP_CIPHER_CTX_free(s->st[i]);
	memset(s, 0, sizeof(*s));
}

static int no_pass(char *b, int n, int w, void *u) { (void)b; (void)n; (void)w; (void)u; return -1; }

EVP_PKEY *svnc_load_client_key(const char *path)
{
	BIO *b = BIO_new_file(path, "rb");
	if (!b)
		return NULL;
	EVP_PKEY *k = d2i_PrivateKey_bio(b, NULL);
	if (!k && BIO_reset(b) == 0)
		k = PEM_read_bio_PrivateKey(b, NULL, no_pass, NULL);
	BIO_free(b);
	if (k && EVP_PKEY_get_base_id(k) != EVP_PKEY_RSA) {
		EVP_PKEY_free(k);
		k = NULL;
	}
	return k;
}
