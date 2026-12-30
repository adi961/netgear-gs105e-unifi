#include <string.h>
#include "gcm.h"
#include "hw.h"
#include "net.h"

const __code uint8_t sbox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
};

// For cipher.asm
__xdata uint8_t gcm_keys[176], gcm_counter[16], gcm_hash[16];
__xdata uint8_t gcm_multiples[16][16];        // of the hash key, by 4 bits
#define round_keys gcm_keys
#define counter gcm_counter
#define hash gcm_hash
#define multiples gcm_multiples
static __xdata uint8_t block[16], first[16];
static __xdata uint8_t header_len;

static __xdata bool sealing;
static __xdata uint8_t breaths;

// Sealing an inform takes seconds, so the network gets its turn in between: nothing it does touches what is being sealed.
// Not with something short: that is tls.c's, which runs from another flash bank than net_poll().
#define LONG 256
static void breathe(void)
{
    time_poll();
    if (sealing && !(++breaths & 7)) {
        net_poll();
    }
}

// --- AES ---

static void aes_key(const __xdata uint8_t *key)
{
    uint8_t i, rcon = 1;
    __xdata uint8_t *w = round_keys;
    memcpy(w, key, 16);
    for (i = 0; i < 10; i++) {
        uint8_t k;
        w[16] = w[0] ^ sbox[w[13]] ^ rcon;
        w[17] = w[1] ^ sbox[w[14]];
        w[18] = w[2] ^ sbox[w[15]];
        w[19] = w[3] ^ sbox[w[12]];
        for (k = 20; k < 32; k++) w[k] = w[k - 16] ^ w[k - 4];
        w += 16;
        rcon = rcon << 1 ^ (rcon & 0x80 ? 0x1B : 0);
    }
}

// --- GHASH ---

static void hash_key(void) __reentrant
{
    uint8_t i, k, carry, next;
    __xdata uint8_t *to;
    const __xdata uint8_t *from;
    memset(multiples, 0, sizeof multiples);
    memset(counter, 0, 16);
    aes_xor(multiples[8]);                  // bit 3 is the lowest power
    for (i = 4; i; i >>= 1) {
        carry = 0;
        for (k = 0; k < 16; k++) {
            next = multiples[i << 1][k];
            multiples[i][k] = next >> 1 | carry;
            carry = next << 7;
        }
        if (carry) multiples[i][0] ^= 0xE1;
    }
    for (i = 3; i < 16; i++) {
        uint8_t low = i & -i;
        if (low == i) continue;
        memcpy(multiples[i], multiples[low], 16);
        to = multiples[i];
        from = multiples[i ^ low];
        for (k = 16; k; k--) *to++ ^= *from++;
    }
}

static void hash_data(const __xdata uint8_t *p, uint16_t len)
{
    for (; len >= 16; len -= 16) {
        hash_add(p);
        p += 16;
        breathe();
    }
    if (!len) return;
    memset(block, 0, 16);
    memcpy(block, p, len);
    hash_add(block);
}

static void hash_lengths(uint8_t header, uint16_t len)
{
    memset(block, 0, 16);
    block[6] = header >> 5;
    block[7] = header << 3;
    block[13] = len >> 13;
    block[14] = (uint8_t)(len >> 5);
    block[15] = (uint8_t)(len << 3);
    hash_add(block);
}

// --- GCM ---

static void count(void)
{
    uint8_t i = 16;
    while (i-- > 12)
        if (++counter[i]) break;
}

void gcm_start(const __xdata uint8_t *key, const __xdata uint8_t *iv, uint8_t iv_len, const __xdata uint8_t *header, uint8_t len)
{
    header_len = len;
    aes_key(key);
    hash_key();
    memset(hash, 0, 16);
    if (iv_len == 12) {
        memcpy(counter, iv, 12);
        memset(counter + 12, 0, 3);
        counter[15] = 1;
    } else {                                // others are hashed
        hash_data(iv, iv_len);
        hash_lengths(0, iv_len);
        memcpy(counter, hash, 16);
    }
    memset(first, 0, 16);
    aes_xor(first);
    memset(hash, 0, 16);
    hash_data(header, len);
}

static void crypt(__xdata uint8_t *p, uint16_t len)
{
    for (; len >= 16; len -= 16) {
        count();
        aes_xor(p);
        p += 16;
        breathe();
    }
    if (!len) return;
    count();
    memcpy(block, p, len);
    aes_xor(block);
    memcpy(p, block, len);
}

void gcm_seal(__xdata uint8_t *data, uint16_t len)
{
    uint8_t i;
    sealing = len >= LONG;
    crypt(data, len);
    hash_data(data, len);
    sealing = false;
    hash_lengths(header_len, len);
    data += len;
    for (i = 0; i < 16; i++) *data++ = hash[i] ^ first[i];
}

bool gcm_right(const __xdata uint8_t *tag, uint16_t len)
{
    uint8_t i, wrong = 0;
    hash_lengths(header_len, len);
    for (i = 0; i < 16; i++) wrong |= *tag++ ^ hash[i] ^ first[i];
    return !wrong;
}

void gcm_piece(__xdata uint8_t *data, uint8_t len)
{
    hash_data(data, len);
    crypt(data, len);
}

bool gcm_open(__xdata uint8_t *data, uint16_t len)
{
    hash_data(data, len);
    if (!gcm_right(data + len, len)) return false;
    crypt(data, len);
    return true;
}
