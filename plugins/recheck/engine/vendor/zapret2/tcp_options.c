/* Extracted from bol-van/zapret2 nfq2/darkmagic.c at
 * a1adf7b868e65c8a77aab608c8bbd9ec8b30a256. MIT; see LICENSE.txt.
 * Only symbol renamed and standalone includes/constants added.
 * Caller validates the TCP data offset and captured length before calling. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <netinet/tcp.h>
#define TCP_KIND_END 0
#define TCP_KIND_NOOP 1
uint8_t *dpi_zapret_tcp_find_option(struct tcphdr *tcp, uint8_t kind)
{
	uint8_t *t = (uint8_t*)(tcp+1);
	uint8_t *end = (uint8_t*)tcp + (tcp->th_off<<2);
	while(t<end)
	{
		switch(*t)
		{
			case TCP_KIND_END:
				return NULL;
			case TCP_KIND_NOOP:
				t++;
				break;
			default: // kind,len,data
				if ((t+1)>=end || t[1]<2 || (t+t[1])>end)
					return NULL;
				if (*t==kind)
					return t;
				t+=t[1];
				break;
		}
	}
	return NULL;
}
