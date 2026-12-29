/* Confere o filtro do modo DSM antigo: mesma saída com qualquer divisão dos dados, e nenhum
 * acesso inválido com lixo. Compilar com -fsanitize=address,undefined. */
#include "../src/dsm_classic.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CH 65536
typedef long (*fn)(dsm_filter *, uint8_t *, size_t);
static long feed(fn f, bool srv, const uint8_t *in, size_t n, size_t max, uint8_t *out)
{
	dsm_filter d; dsm_filter_init(&d, srv);
	long t = 0;
	for (size_t i = 0; i < n;) {
		size_t k = 1 + (size_t)rand() % max; if (k > n - i) k = n - i;
		uint8_t *x = malloc(k + DSM_SLACK); memcpy(x, in + i, k);
		long r = f(&d, x, k);
		if (r >= 0) { assert((size_t)r <= k + DSM_SLACK); if (out) memcpy(out + t, x, (size_t)r); t += r; }
		free(x); if (r < 0) return -1;
		i += k;
	}
	return t;
}
int main(void)
{
	static uint8_t in[300000], w[300000], o[400000];
	size_t n = 0, m = 0;
#define A(...) do { uint8_t q[] = { __VA_ARGS__ }; memcpy(in + n, q, sizeof q); n += sizeof q; } while (0)
#define W(...) do { uint8_t q[] = { __VA_ARGS__ }; memcpy(w + m, q, sizeof q); m += sizeof q; } while (0)
#define Z20 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
	/* servidor: init, bell, atualização com raw + copyrect + zrle + newfbsize, área de transferência */
	A(Z20, 0,0,0,3, 'a','b','c'); W(Z20, 0,0,0,3, 'a','b','c');
	for (int i = 0; i < 1000; i++) {
		A(2,2, 0,0,0,0,4, 0,1,0,2,0,1,0,1,0,0,0,0, 0,0,0,4, 9,8,7,6, 0,1,0,2,0,1,0,1,0,0,0,1, 5,5,5,5,
		  0,0,0,0,0,1,0,1,0,0,0,16, 0,0,0,6, 0,0,0,2,7,7, 0,0,0,0,0,9,0,9,255,255,255,33, 13,13, 3,3,0,0,0,0,0,0,2,'o','i');
		W(2, 0,0,0,4, 0,1,0,2,0,1,0,1,0,0,0,0, 9,8,7,6, 0,1,0,2,0,1,0,1,0,0,0,1, 5,5,5,5,
		  0,0,0,0,0,1,0,1,0,0,0,16, 0,0,0,2,7,7, 0,0,0,0,0,9,0,9,255,255,255,33, 3,0,0,0,0,0,0,2,'o','i');
	}
	for (int i = 0; i < 300; i++) { long r = feed(dsm_filter_server, true, in, n, i % 2 ? 40 : CH, o); assert(r == (long)m && !memcmp(o, w, m)); }
	/* cliente: init, pixel format, codificações (tight e cursor retirados), tecla, ponteiro */
	n = m = 0; A(1); W(1);
	for (int i = 0; i < 9000; i++) {
		A(0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 2,0,0,4, 0,0,0,7, 0,0,0,16, 255,255,255,17, 0,0,0,0, 4,1,0,0,0,0,0,65, 5,0,0,1,0,1);
		W(0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 2,2,0,0,2, 0,0,0,16, 0,0,0,0, 4,4,1,0,0,0,0,0,65, 5,5,0,0,1,0,1);
		if (n > 250000) break;
	}
	for (int i = 0; i < 100; i++) { long r = feed(dsm_filter_client, false, in, n, i % 2 ? 40 : CH, o); assert(r == (long)m && !memcmp(o, w, m)); }
	for (int i = 0; i < 65536; i += 4) memcpy(in + i, "\x09\0\0\0", 4); /* pior caso de crescimento */

	assert(feed(dsm_filter_client, false, (memmove(in + 1, in, 65535), in[0] = 1, in), 65533, CH, o) > 0);
	for (int i = 0; i < 40000; i++) { /* lixo com estrutura parcial */
		size_t l = 24 + (size_t)rand() % 900;
		for (size_t j = 0; j < l; j++) in[j] = rand() % 3 ? (uint8_t)(rand() % 6) : (uint8_t)rand();
		memset(in + 20, 0, 4); if (i & 1) in[24] = in[25] = 0;
		feed(dsm_filter_server, true, in, l, 200, NULL); feed(dsm_filter_client, false, in, l, 200, NULL);
	}
	puts("filtro OK"); return 0;
}
