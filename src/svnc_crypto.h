/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef SVNC_CRYPTO_H
#define SVNC_CRYPTO_H
#include <openssl/evp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Bits de "flags" do desafio/resposta */
#define SVNC_F_AES_OFB      0x00000001u
#define SVNC_F_AES_CFB8     0x00000020u
#define SVNC_F_3AES_CFB8    0x00000040u
#define SVNC_F_KEY128       0x00001000u
#define SVNC_F_KEY192       0x00002000u
#define SVNC_F_KEY256       0x00004000u
#define SVNC_F_CLIENT_AUTH  0x00010000u
#define SVNC_F_PASSPHRASE   0x00020000u
#define SVNC_F_WEAK_WRAP    0x00040000u  /* chave pública embrulhada em Blowfish-56 */
#define SVNC_F_NEW_KEY      0x00800000u  /* PBKDF2 + IV aleatório */

typedef struct {
	uint32_t flags;
	char auth_id[261];
	const uint8_t *salt, *iv, *wrapped, *hash;
	size_t wrapped_len;
} svnc_challenge;

/* Um sentido do canal: 1 estágio (AES) ou 3 (3AES, EDE). */
typedef struct { EVP_CIPHER_CTX *st[3]; int n; } svnc_stream;

typedef enum { SVNC_UNWRAP_OK, SVNC_UNWRAP_BAD_PASSWORD, SVNC_UNWRAP_ERROR } svnc_unwrap;

bool svnc_challenge_parse(const uint8_t *p, size_t n, svnc_challenge *c, char *err, size_t errlen);
/* pass == NULL usa a constante pública do plugin (embaralhamento, não segredo). */
svnc_unwrap svnc_challenge_unwrap(const svnc_challenge *c, const char *pass, uint8_t **der, size_t *der_len);
/* want == NULL: a mais forte oferecida. 0 se não houver. */
uint32_t svnc_select_cipher(uint32_t flags, const char *want, const char **name);
bool svnc_list_ciphers(uint32_t flags, char *out, size_t n);
/* Gera o segredo, monta a resposta (malloc) e prepara os dois sentidos. */
bool svnc_build_response(const svnc_challenge *c, const uint8_t *der, size_t der_len, EVP_PKEY *server,
			 EVP_PKEY *client, uint32_t sel, svnc_stream *rx, svnc_stream *tx,
			 uint8_t **resp, size_t *resp_len, char *err, size_t errlen);
bool svnc_stream_apply(svnc_stream *s, uint8_t *buf, size_t n);
void svnc_stream_free(svnc_stream *s);
EVP_PKEY *svnc_load_client_key(const char *path);
#endif
