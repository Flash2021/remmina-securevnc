/* Plugins DSM antigos, que cifram o fluxo RFB inteiro desde o primeiro byte (MSRC4Plugin).
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef DSM_CLASSIC_H
#define DSM_CLASSIC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MSRC4_HEADER 27 /* salt de 11 bytes + IV de 16; o plugin os envia, mas o RC4 não os usa */

typedef struct { uint8_t s[256], i, j; } rc4_state;
void rc4_init(rc4_state *r, const uint8_t *key, size_t n);
void rc4_apply(rc4_state *r, uint8_t *buf, size_t n);

/* false se o arquivo não for um rc4.key de 128 bits */
bool msrc4_key_from_file(const char *path, uint8_t key[16]);
bool msrc4_key_from_password(const char *pw, uint8_t key[16]);
/* Resposta da autenticação VNC comum (tipo 2) */
bool vnc_auth_response(const char *pw, uint8_t challenge[16]);

/* Com esses plugins o UltraVNC altera o RFB depois do ServerInit: repete o tipo antes de cada
 * mensagem, nos dois sentidos, e põe um tamanho (u32) depois do cabeçalho de cada retângulo
 * codificado. O filtro converte de e para RFB comum e limita as codificações pedidas às que
 * têm um retângulo por bloco. Trabalha no lugar: buf precisa de DSM_SLACK bytes além de n.
 * Devolve o novo tamanho, ou -1 se perder a sincronia. */
#define DSM_SLACK 24576
typedef struct {
	uint8_t h[4096];
	size_t have, need;
	uint64_t pass;      /* bytes a repassar sem olhar */
	int state;
	unsigned rects;
} dsm_filter;
void dsm_filter_init(dsm_filter *f, bool from_server);
long dsm_filter_server(dsm_filter *f, uint8_t *buf, size_t n);
long dsm_filter_client(dsm_filter *f, uint8_t *buf, size_t n);
#endif
