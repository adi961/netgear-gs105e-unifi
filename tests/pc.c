// What the firmware's modules under test need around them on a PC: what is in assembler the slow way, and a network that
// is two buffers. See tests/crypto.py.
#include <string.h>
#include <sys/random.h>
#include "gcm.h"
#include "hw.h"
#include "lent.h"
#include "net.h"
#include "settings.h"

lent_t lent;
settings_t settings;
uint8_t inform_buffer[INFORM_SIZE];
uint32_t uptime;

void time_poll(void) {}
void net_poll(void) {}
void put_text(const char *s) { (void)s; }
void put_hex(uint8_t v) { (void)v; }
void put_char(char c) { (void)c; }

// --- field.asm ---

static uint8_t a[32], b[32];
static const uint8_t prime[33] = {255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, [24] = 1, [28] = 255, 255, 255, 255};

// a = v, 33 bytes, brought below 2^256
static void wrap(uint8_t *v)
{
    while (v[32]) {
        int borrow = 0;
        for (int i = 0; i < 33; i++) {
            int d = v[i] - prime[i] - borrow;
            v[i] = d;
            borrow = d < 0;
        }
    }
    memcpy(a, v, 32);
}

void field_a(const uint8_t *number) { memcpy(a, number, 32); }
void field_b(const uint8_t *number) { memcpy(b, number, 32); }
void field_out(uint8_t *number) { memcpy(number, a, 32); }

void field_add(void)
{
    uint8_t v[33];
    int carry = 0;
    for (int i = 0; i < 32; i++) v[i] = carry = a[i] + b[i] + (carry >> 8);
    v[32] = carry >> 8;
    wrap(v);
}

void field_subtract(void)
{
    int below;
    int borrow = 0;
    for (int i = 0; i < 32; i++) {
        int d = a[i] - b[i] - borrow;
        a[i] = d;
        borrow = d < 0;
    }
    for (below = borrow; below;) {
        int carry = 0;
        for (int i = 0; i < 32; i++) a[i] = carry = a[i] + prime[i] + (carry >> 8);
        below -= carry >> 8;
    }
}

void field_multiply(void)
{
    uint8_t w[66] = {0}, v[33];
    for (int i = 0; i < 32; i++) {
        int carry = 0;
        for (int k = 0; k < 34; k++) w[i + k] = carry = w[i + k] + (k < 32 ? a[i] * b[k] : 0) + (carry >> 8);
    }
    for (int i = 0; i < 32; i++) {
        int carry = 0;
        uint8_t m = w[i];
        for (int k = 0; k < 66 - i; k++) w[i + k] = carry = w[i + k] + (k < 32 ? m * prime[k] : 0) + (carry >> 8);
    }
    memcpy(v, w + 32, 33);
    wrap(v);
}

// --- net.c, inform.c, random.c ---

uint8_t said[4096], heard[4096];
uint16_t said_len;
bool connected, closed, take_it = true;

void random_bytes(uint8_t *to) { (void)!getrandom(to, 32, 0); }

void tls_say(const uint8_t *data, uint16_t len, bool close)
{
    if (len) memcpy(said + said_len, data, len);
    said_len += len;
    closed |= close;
}

bool tls_connected(void) { return connected; }
void tls_drop(void) { connected = false; }
void tls_peer(uint8_t *ip) { memcpy(ip, "\xC0\xA8\x00\x0A", 4); }

bool inform_adopt(uint8_t *words, const uint8_t *from)
{
    (void)from;
    strcpy((char *)heard, (const char *)words);
    settings.adopted = take_it;
    return take_it;
}

// --- block.asm ---

void sha_block(hash_t *hash)
{
    static const uint32_t constants[64] = {
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
        0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
        0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
        0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
        0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
        0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
        0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
        0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
    };
    uint32_t v[8], w[64];
    memcpy(v, hash->state, 32);
    memcpy(w, hash->block, 64);
#define ROTATE(x, n) ((x) >> (n) | (x) << (32 - (n)))
    for (int i = 0; i < 64; i++) {
        if (i >= 16) w[i] = w[i - 16] + w[i - 7] + (ROTATE(w[i - 15], 7) ^ ROTATE(w[i - 15], 18) ^ w[i - 15] >> 3) + (ROTATE(w[i - 2], 17) ^ ROTATE(w[i - 2], 19) ^ w[i - 2] >> 10);
        uint32_t one = v[7] + (ROTATE(v[4], 6) ^ ROTATE(v[4], 11) ^ ROTATE(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + constants[i] + w[i];
        uint32_t two = (ROTATE(v[0], 2) ^ ROTATE(v[0], 13) ^ ROTATE(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 28);
        v[4] += one;
        v[0] = one + two;
    }
    for (int i = 0; i < 8; i++) hash->state[i] += v[i];
}

// --- cipher.asm ---

static uint8_t twice(uint8_t a) { return a << 1 ^ (a & 0x80 ? 0x1B : 0); }

void aes_xor(uint8_t *data)
{
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = gcm_counter[i] ^ gcm_keys[i];
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) t[i] = sbox[s[(i + 4 * (i & 3)) & 15]];
        for (int i = 0; i < 16; i++) {
            const uint8_t *c = t + (i & 12);
            uint8_t mixed = t[i] ^ c[0] ^ c[1] ^ c[2] ^ c[3] ^ twice(t[i] ^ c[(i + 1) & 3]);
            s[i] = (round < 10 ? mixed : t[i]) ^ gcm_keys[16 * round + i];
        }
    }
    for (int i = 0; i < 16; i++) data[i] ^= s[i];
}

void hash_add(const uint8_t *data)
{
    uint8_t v[16], z[16] = {0};                  // gcm_multiples[8] is the hash key itself
    memcpy(v, gcm_multiples[8], 16);
    for (int i = 0; i < 128; i++) {
        if ((gcm_hash[i >> 3] ^ data[i >> 3]) << (i & 7) & 0x80)
            for (int k = 0; k < 16; k++) z[k] ^= v[k];
        uint8_t carry = v[15] & 1;
        for (int k = 15; k; k--) v[k] = v[k] >> 1 | v[k - 1] << 7;
        v[0] = v[0] >> 1 ^ (carry ? 0xE1 : 0);
    }
    memcpy(gcm_hash, z, 16);
}
