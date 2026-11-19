/* SPDX-License-Identifier: MIT
 * One Ed25519 operation per wrapper, all setup included:
 *   public: key is the 32-byte seed, out the 32-byte public key;
 *   sign:   key is sk = seed || pk (64 bytes), in[0..len) the message, out the signature;
 *   verify: key is the 32-byte public key, in[0..len) the message, nonce the 64-byte
 *           signature; status is 0 when the signature is accepted.
 * m0c and m0cf are the compact and fast builds of the release asset; build.py renames the
 * fast build's three exports to m0cf_* so both link into one image (.text unchanged). */
#include "job.h"
#include "m0crypto/ed25519.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include "monocypher.h"
#include "monocypher-ed25519.h"

void m0cf_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32]);
void m0cf_ed25519_sign(uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t sk[64]);
int m0cf_ed25519_verify(const uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t pk[32]);

void run_m0c_public(Job *j) { m0c_ed25519_pubkey(j->out, j->key); j->status = 0; }
void run_m0c_sign(Job *j) { m0c_ed25519_sign(j->out, j->in, j->len, j->key); j->status = 0; }
void run_m0c_verify(Job *j) { j->status = m0c_ed25519_verify(j->nonce, j->in, j->len, j->key); }

void run_m0cf_public(Job *j) { m0cf_ed25519_pubkey(j->out, j->key); j->status = 0; }
void run_m0cf_sign(Job *j) { m0cf_ed25519_sign(j->out, j->in, j->len, j->key); j->status = 0; }
void run_m0cf_verify(Job *j) { j->status = m0cf_ed25519_verify(j->nonce, j->in, j->len, j->key); }

/* wolfSSL public API on a key object the caller holds. Sign imports sk with trusted = 1,
 * which uses the caller's public key as the other comparators do; trusted = 0 would
 * recompute it with a second fixed-base multiplication. */
CALLER_STATE(wolf_public, sizeof(ed25519_key));
CALLER_STATE(wolf_sign, sizeof(ed25519_key));
CALLER_STATE(wolf_verify, sizeof(ed25519_key));

void run_wolf_public(Job *j) {
    ed25519_key key;
    int r = wc_ed25519_init(&key);
    if (!r) r = wc_ed25519_import_private_only(j->key, 32, &key);
    if (!r) r = wc_ed25519_make_public(&key, j->out, 32);
    wc_ed25519_free(&key);
    j->status = r;
}
void run_wolf_sign(Job *j) {
    ed25519_key key;
    word32 length = 64;
    int r = wc_ed25519_init(&key);
    if (!r) r = wc_ed25519_import_private_key_ex(j->key, 32, j->key + 32, 32, &key, 1);
    if (!r) r = wc_ed25519_sign_msg(j->in, (word32)j->len, j->out, &length, &key);
    wc_ed25519_free(&key);
    j->status = r;
}
void run_wolf_verify(Job *j) {
    ed25519_key key;
    int accepted = 0;
    int r = wc_ed25519_init(&key);
    if (!r) r = wc_ed25519_import_public(j->key, 32, &key);
    if (!r) r = wc_ed25519_verify_msg(j->nonce, 64, j->in, (word32)j->len, &accepted, &key);
    wc_ed25519_free(&key);
    j->status = (r == 0 && accepted == 1) ? 0 : -1;
}

/* Monocypher 4 optional RFC 8032 Ed25519 (SHA-512). crypto_ed25519_key_pair writes the
 * 64-byte secret key next to the public key and wipes the seed it is given, so the caller
 * holds a 64-byte secret key and a 32-byte copy of the seed. Sign takes sk = seed || pk and
 * uses that public key, as m0c does. */
CALLER_STATE(mono_public, 64 + 32);

void run_mono_public(Job *j) {
    uint8_t secret[64], seed[32];
    for (int i = 0; i < 32; i++) seed[i] = j->key[i];
    crypto_ed25519_key_pair(secret, j->out, seed);
    crypto_wipe(secret, 64);
    j->status = 0;
}
void run_mono_sign(Job *j) { crypto_ed25519_sign(j->out, j->key, j->in, j->len); j->status = 0; }
void run_mono_verify(Job *j) { j->status = crypto_ed25519_check(j->nonce, j->key, j->in, j->len); }
