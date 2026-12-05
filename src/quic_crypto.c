#include "quic_crypto.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdlib.h>
#include <string.h>
static int expand(const uint8_t secret[32], const char *label, uint8_t *out, size_t n) {
    uint8_t info[80], digest[32];
    size_t len = strlen(label);
    unsigned produced;
    if (n > 32 || len > 64)
        return -1;
    info[0] = (uint8_t)(n >> 8);
    info[1] = (uint8_t)n;
    info[2] = (uint8_t)len;
    memcpy(info + 3, label, len);
    info[3 + len] = 0;
    info[4 + len] = 1;
    if (!HMAC(EVP_sha256(), secret, 32, info, len + 5, digest, &produced) || produced != 32)
        return -1;
    memcpy(out, digest, n);
    OPENSSL_cleanse(digest, sizeof(digest));
    return 0;
}
static int derive(uint32_t version, const uint8_t *dcid, size_t n, bool server,
                  struct dpi_quic_keys *k);
int dpi_quic_keys_fresh(uint32_t version, const uint8_t *dcid, size_t n, bool server,
                        struct dpi_quic_keys *k) {
    if (!n || n > DPI_QUIC_CID_MAX || (version != DPI_QUIC_V1 && version != DPI_QUIC_V2))
        return -1;
    return derive(version, dcid, n, server, k);
}
/* Ключи Initial выводятся только из версии и DCID, поэтому все пакеты одного
 * соединения делят один вывод (шесть HMAC). Кэш — цепочки по хешу DCID; при
 * DPI_QUIC_KEY_CACHE записях он сбрасывается целиком: промах стоит один вывод. */
#define DPI_QUIC_KEY_CACHE 4096u
#define DPI_QUIC_KEY_BUCKETS 1024u
struct key_entry {
    struct key_entry *next;
    uint32_t version;
    uint8_t server, length, dcid[DPI_QUIC_CID_MAX];
    struct dpi_quic_keys keys;
};
static struct key_entry *key_table[DPI_QUIC_KEY_BUCKETS];
static unsigned key_count;
static unsigned key_bucket(uint32_t version, const uint8_t *dcid, size_t n, bool server) {
    uint64_t h = UINT64_C(14695981039346656037) ^ version ^ ((uint64_t)server << 40);
    for (size_t i = 0; i < n; ++i)
        h = (h ^ dcid[i]) * UINT64_C(1099511628211);
    h ^= h >> 29;
    return (unsigned)h & (DPI_QUIC_KEY_BUCKETS - 1);
}
int dpi_quic_keys(uint32_t version, const uint8_t *dcid, size_t n, bool server,
                  struct dpi_quic_keys *k) {
    if (!n || n > DPI_QUIC_CID_MAX || (version != DPI_QUIC_V1 && version != DPI_QUIC_V2))
        return -1;
    unsigned b = key_bucket(version, dcid, n, server);
    for (const struct key_entry *e = key_table[b]; e; e = e->next)
        if (e->version == version && e->server == server && e->length == n &&
            !memcmp(e->dcid, dcid, n)) {
            *k = e->keys;
            return 0;
        }
    if (derive(version, dcid, n, server, k))
        return -1;
    if (key_count >= DPI_QUIC_KEY_CACHE) {
        for (unsigned i = 0; i < DPI_QUIC_KEY_BUCKETS; ++i)
            for (struct key_entry *e = key_table[i], *next; e; e = next) {
                next = e->next;
                OPENSSL_cleanse(e, sizeof(*e));
                free(e);
            }
        memset(key_table, 0, sizeof(key_table));
        key_count = 0;
    }
    struct key_entry *e = malloc(sizeof(*e));
    if (e) { /* без памяти ключи просто не кэшируются */
        e->version = version;
        e->server = server;
        e->length = (uint8_t)n;
        memcpy(e->dcid, dcid, n);
        e->keys = *k;
        e->next = key_table[b];
        key_table[b] = e;
        ++key_count;
    }
    return 0;
}
static int derive(uint32_t version, const uint8_t *dcid, size_t n, bool server,
                  struct dpi_quic_keys *k) {
    static const uint8_t v1[] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
    static const uint8_t v2[] = {0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                                 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};
    if (!n || n > DPI_QUIC_CID_MAX || (version != DPI_QUIC_V1 && version != DPI_QUIC_V2))
        return -1;
    uint8_t initial[32], secret[32];
    unsigned produced;
    const uint8_t *salt = version == DPI_QUIC_V1 ? v1 : v2;
    if (!HMAC(EVP_sha256(), salt, 20, dcid, n, initial, &produced) || produced != 32)
        return -1;
    int status = expand(initial, server ? "tls13 server in" : "tls13 client in", secret, 32);
    if (!status)
        status = expand(secret, version == DPI_QUIC_V1 ? "tls13 quic key" : "tls13 quicv2 key",
                        k->key, sizeof(k->key));
    if (!status)
        status = expand(secret, version == DPI_QUIC_V1 ? "tls13 quic iv" : "tls13 quicv2 iv", k->iv,
                        sizeof(k->iv));
    if (!status)
        status = expand(secret, version == DPI_QUIC_V1 ? "tls13 quic hp" : "tls13 quicv2 hp", k->hp,
                        sizeof(k->hp));
    OPENSSL_cleanse(initial, sizeof(initial));
    OPENSSL_cleanse(secret, sizeof(secret));
    return status;
}
static int mask(const struct dpi_quic_keys *k, const uint8_t sample[16], uint8_t out[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;
    int bytes = 0, ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, k->hp, NULL) == 1 &&
                        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
                        EVP_EncryptUpdate(ctx, out, &bytes, sample, 16) == 1 && bytes == 16;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}
static uint64_t packet_number(uint64_t truncated, unsigned bytes, uint64_t expected) {
    uint64_t window = UINT64_C(1) << (bytes * 8), half = window / 2;
    uint64_t candidate = (expected & ~(window - 1)) | truncated;
    if (candidate + half <= expected && candidate < (UINT64_C(1) << 62) - window)
        candidate += window;
    else if (candidate > expected + half && candidate >= window)
        candidate -= window;
    return candidate;
}
static void nonce(const struct dpi_quic_keys *k, uint64_t pn, uint8_t out[12]) {
    memcpy(out, k->iv, 12);
    for (unsigned i = 0; i < 8; ++i) {
        out[11 - i] ^= (uint8_t)pn;
        pn >>= 8;
    }
}
int dpi_quic_open(const uint8_t *b, size_t n, const struct dpi_quic_keys *k, uint64_t expected,
                  struct dpi_quic_open *p) {
    p->plain_length = 0;
    if (expected >= (UINT64_C(1) << 62) || dpi_quic_header(b, n, &p->wire) ||
        p->wire.type != DPI_QUIC_INITIAL)
        return -1;
    size_t off = p->wire.pn_offset;
    uint8_t hp[16];
    if (off + 20 > p->wire.packet_length || off + 4 > DPI_QUIC_HEADER_MAX ||
        mask(k, b + off + 4, hp))
        return -1;
    p->header[0] = b[0] ^ (hp[0] & 15u);
    if (p->header[0] & 12u)
        return -1;
    p->pn_length = (p->header[0] & 3u) + 1;
    p->header_length = off + p->pn_length;
    if (p->header_length > DPI_QUIC_HEADER_MAX || p->wire.packet_length - p->header_length < 16)
        return -1;
    memcpy(p->header + 1, b + 1, p->header_length - 1);
    uint64_t truncated = 0;
    for (unsigned i = 0; i < p->pn_length; ++i) {
        p->header[off + i] ^= hp[i + 1];
        truncated = (truncated << 8) | p->header[off + i];
    }
    p->packet_number = packet_number(truncated, p->pn_length, expected);
    size_t crypt = p->wire.packet_length - p->header_length - 16;
    if (crypt > sizeof(p->plain))
        return -1;
    uint8_t iv[12];
    nonce(k, p->packet_number, iv);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;
    int bytes = 0, tail = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, k->key, iv) == 1 &&
             EVP_DecryptUpdate(ctx, NULL, &bytes, p->header, (int)p->header_length) == 1 &&
             EVP_DecryptUpdate(ctx, p->plain, &bytes, b + p->header_length, (int)crypt) == 1 &&
             bytes == (int)crypt &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                 (void *)(b + p->wire.packet_length - 16)) == 1 &&
             EVP_DecryptFinal_ex(ctx, p->plain + bytes, &tail) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(p->plain, sizeof(p->plain));
        p->plain_length = 0;
        return -1;
    }
    p->plain_length = crypt;
    return 0;
}
int dpi_quic_seal(const struct dpi_quic_open *p, const struct dpi_quic_keys *k,
                  const uint8_t *plain, size_t n, uint8_t *out, size_t cap, size_t *written) {
    if (n > DPI_QUIC_PACKET_MAX || p->header_length > DPI_QUIC_HEADER_MAX ||
        p->header_length + 16 + n > cap || p->header_length + 16 + n > DPI_QUIC_PACKET_MAX ||
        p->pn_length < 1 || p->pn_length > 4)
        return -1;
    size_t total = p->header_length + n + 16;
    memcpy(out, p->header, p->header_length);
    if (!dpi_quic_varint_write(out + p->wire.length_offset,
                               p->header_length - p->wire.length_offset, n + 16 + p->pn_length,
                               (unsigned)p->wire.length_width))
        return -1;
    if (p->wire.pn_offset + 20 > total)
        return -1;
    uint8_t iv[12];
    nonce(k, p->packet_number, iv);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;
    int bytes = 0, tail = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, k->key, iv) == 1 &&
             EVP_EncryptUpdate(ctx, NULL, &bytes, out, (int)p->header_length) == 1 &&
             EVP_EncryptUpdate(ctx, out + p->header_length, &bytes, plain, (int)n) == 1 &&
             bytes == (int)n &&
             EVP_EncryptFinal_ex(ctx, out + p->header_length + bytes, &tail) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + p->header_length + n) == 1;
    EVP_CIPHER_CTX_free(ctx);
    uint8_t hp[16];
    if (!ok || mask(k, out + p->wire.pn_offset + 4, hp))
        return -1;
    out[0] ^= hp[0] & 15u;
    for (unsigned i = 0; i < p->pn_length; ++i)
        out[p->wire.pn_offset + i] ^= hp[i + 1];
    *written = total;
    return 0;
}
/* Retry is plaintext but has a version-specific integrity tag. Public Initial
 * keys and Retry tags authenticate the envelope, not the server's identity. */
int dpi_quic_retry(const uint8_t *b, size_t n, const uint8_t *original, size_t length) {
    struct dpi_quic_header h;
    if (!length || length > 20 || dpi_quic_header(b, n, &h) || h.type != DPI_QUIC_RETRY || n < 16)
        return -1;
    static const uint8_t key1[] = {0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
                                   0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e};
    static const uint8_t iv1[] = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63,
                                  0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb};
    static const uint8_t key2[] = {0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
                                   0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92};
    static const uint8_t iv2[] = {0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c,
                                  0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a};
    uint8_t prefix[21], tag[16], dummy[16];
    prefix[0] = (uint8_t)length;
    memcpy(prefix + 1, original, length);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;
    int bytes = 0;
    int ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, h.version == DPI_QUIC_V1 ? key1 : key2,
                           h.version == DPI_QUIC_V1 ? iv1 : iv2) == 1 &&
        EVP_EncryptUpdate(ctx, NULL, &bytes, prefix, (int)length + 1) == 1 &&
        EVP_EncryptUpdate(ctx, NULL, &bytes, b, (int)n - 16) == 1 &&
        EVP_EncryptFinal_ex(ctx, dummy, &bytes) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok && !CRYPTO_memcmp(tag, b + n - 16, 16) ? 0 : -1;
}
