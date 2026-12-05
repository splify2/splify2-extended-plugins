#include "nfqws2_plan.h"
#include <arpa/inet.h>
#include <string.h>
int dpi_nfqws2_plan(FILE *out, const struct dpi_target *t, const struct dpi_recipe *r) {
    if (!out || !t->port || !dpi_recipe_valid(r,t->proto) ||
        (t->family != 4 && t->family != 6) || !memchr(t->host, 0, sizeof(t->host))) return -1;
    /* Для новых вариантов нет полного эквивалента в этом экспортёре:
     * он не переносит raw-блобы, ограничения TS и правила сборки ClientHello.
     * Отказываем до записи любого аргумента, не подменяем вариант старым. */
    if(dpi_recipe_extended(r))return -1;
    bool quic = t->proto == 17;
    for (size_t i=0; t->host[i]; ++i) {
        unsigned char c = (unsigned char)t->host[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return -1;
    }
    /* Reject unrepresentable native parameters before writing any output. */
    for(unsigned i=0;i<r->count;++i){const struct dpi_modification *m=&r->mods[i];
        /* Нативный Google Initial не представим через fake_default_quic. */
        if(m->kind==DPI_MOD_FAKE_QUIC||m->kind==DPI_MOD_FAKE_STUN||m->kind==DPI_MOD_QUIC_SPLIT||m->kind==DPI_MOD_QUIC_DISORDER||m->position==2||m->kind==DPI_MOD_IPFRAG||(m->fooling&(DPI_FOOL_TTL4|DPI_FOOL_TTL6|DPI_FOOL_TTL8))||
           (m->kind==DPI_MOD_FAKE_TLS&&m->position))return -1;
    }
    char address[INET6_ADDRSTRLEN];
    if (!inet_ntop(t->family == 4 ? AF_INET : AF_INET6, t->address, address, sizeof(address))) return -1;
    fprintf(out, "--filter-%s=%u\n--filter-l7=%s\n--ipset-ip=%s\n",
            quic ? "udp" : "tcp", t->port, quic ? "quic" : "tls", address);
    if (t->host[0]) fprintf(out, "--hostlist-domains=^%s\n", t->host);
    fprintf(out, "--in-range=x\n--out-range=-d4\n--payload=%s\n", quic ? "quic_initial" : "tls_client_hello");
    for (unsigned i=0;i<r->count;++i) {
        const struct dpi_modification *m=&r->mods[i];
        const char *position=m->position ? "1,sniext+1" : "1,midsld";
        switch (m->kind) {
        case DPI_MOD_SPLIT: fprintf(out,"--lua-desync=multisplit:pos=%s",position); break;
        case DPI_MOD_DISORDER: fprintf(out,"--lua-desync=multidisorder:pos=%s",position); break;
        case DPI_MOD_FAKE_TLS: fputs("--lua-desync=fake:blob=fake_default_tls",out); break;
        case DPI_MOD_HOSTFAKE: fprintf(out,"--lua-desync=hostfakesplit:host=%s",m->position?"ozon.ru":"example.org"); break;
        default: return -1;
        }
        if(m->overlap)fprintf(out,":seqovl=%u",m->overlap);
        if (m->fooling & DPI_FOOL_MD5) fputs(":tcp_md5",out);
        if (m->fooling & DPI_FOOL_BADSEQ) fputs(":tcp_seq=-10000",out);
        if (m->fooling & DPI_FOOL_BADSUM) fputs(":badsum",out);
        if (m->fooling & DPI_FOOL_TS) fputs(":tcp_ts=-10000",out);
        if (m->repeats>1) fprintf(out,":repeats=%u",m->repeats);
        fputc('\n',out);
    }
    return ferror(out) ? -1 : 0;
}
