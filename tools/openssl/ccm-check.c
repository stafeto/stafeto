// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

// The check of CVE-2026-72896 in the OpenSSL of the image (cargo xtask net-tls).
// A CCM key is installed first and the length of the nonce after it. Two nonces
// of 12 bytes that differ in the last byte alone must give what the same nonces
// give when the length is set before the key, or the library must refuse one of
// the calls. Before 3.5.11 the nonce was cut to 7 bytes with no error, and the
// two gave the same ciphertext and tag.

#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>

#define NONCE 12
// The default of CCM: a tag length set after the key is a second fault of the same
// kind, which ends the unrepaired library's call and would hide the first.
#define TAG 12
#define TEXT 32

static const unsigned char key[16] = "0123456789abcdef";
static const unsigned char plain[TEXT] = "the same text under both nonces";

// Encrypts with the lengths set before the key (`late` 0) or after it (1).
// 0 for a refusal of the library.
static int seal(int late, const unsigned char *nonce, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0, ok;

    ok = ctx != NULL
         && EVP_EncryptInit_ex(ctx, EVP_aes_128_ccm(), NULL,
                               late ? key : NULL, NULL) == 1
         && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, NONCE, NULL) == 1
         && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG, NULL) == 1
         && EVP_EncryptInit_ex(ctx, NULL, NULL, late ? NULL : key, nonce) == 1
         && EVP_EncryptUpdate(ctx, NULL, &n, NULL, TEXT) == 1
         && EVP_EncryptUpdate(ctx, out, &n, plain, TEXT) == 1
         && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG, out + TEXT) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int main(void)
{
    unsigned char nonce[NONCE] = "nonce-bytes";
    unsigned char want[TEXT + TAG], got[TEXT + TAG];
    int i;

    for (i = 0; i < 2; i++) {
        nonce[NONCE - 1] = (unsigned char)('0' + i);
        if (!seal(0, nonce, want)) {
            puts("ccm-check: failed: the lengths before the key are refused");
            return 1;
        }
        if (seal(1, nonce, got) && memcmp(want, got, sizeof(want)) != 0) {
            puts("ccm-check: failed: a nonce set after the key was cut short");
            return 1;
        }
    }
    puts("ccm-check: ok");
    return 0;
}
