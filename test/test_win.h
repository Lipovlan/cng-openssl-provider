#pragma once

/*
 * Helpers that make certificates with CNG keys in the Windows certificate store. They are in a file of their own,
 * because the Windows and the OpenSSL headers define the same macro names.
 */

#include <stddef.h>

#define CNG_TEST_FINGERPRINT_SIZE 32

enum cng_test_key_type {
    CNG_TEST_RSA_2048,
    CNG_TEST_RSA_3072,
    CNG_TEST_P256,
    CNG_TEST_P384,
    CNG_TEST_P521,
    /* The curves of P-256, P-384 and P-521 on a key made with the generic ECDSA algorithm */
    CNG_TEST_P256_GENERIC,
    CNG_TEST_P384_GENERIC,
    CNG_TEST_P521_GENERIC,
    /* A curve that the provider does not support; the system may not have it, then creating the identity fails */
    CNG_TEST_SECP256K1,
    /* A key of the ECDH group whose usage does not allow signing; the provider leaves it out */
    CNG_TEST_P256_ECDH_NO_SIGNING
};

typedef struct cng_test_identity cng_test_identity;

/* Create a non-exportable key and a self-signed certificate for it in the MY store of the current user, or of the
 * local machine. Returns NULL on failure. */
cng_test_identity *cng_test_identity_create(enum cng_test_key_type type, int machine);

/* The same, but the key and the certificate come from a PFX file that Windows exported and that is imported without
 * the exportable flag. Such a file names the key storage provider, so the key goes back to the same one. Returns NULL
 * on failure. */
cng_test_identity *cng_test_identity_create_from_pfx(enum cng_test_key_type type, int machine);

/* Import a PFX file that was made elsewhere, with the password "test" and without the exportable flag, and put its
 * certificate in the MY store. The system decides which provider and which kind of key the import produces. Returns
 * NULL on failure. */
cng_test_identity *cng_test_identity_import_pfx(const unsigned char *data, unsigned long size, int machine);

/* The provider and the algorithm group of the key, for the output of a failed test */
void cng_test_identity_describe(const cng_test_identity *identity, char *text, size_t size);

/* SHA-256 fingerprint of the certificate, binary and as 64 hexadecimal digits (plus the terminating zero) */
const unsigned char *cng_test_identity_fingerprint(const cng_test_identity *identity);
void cng_test_identity_fingerprint_hex(const cng_test_identity *identity, char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1]);

/* DER of the certificate */
const unsigned char *cng_test_identity_der(const cng_test_identity *identity, unsigned long *length);

/* Delete the key but leave the certificate in the store */
void cng_test_identity_delete_key(cng_test_identity *identity);

/* Remove the certificate from the store and delete the key */
void cng_test_identity_destroy(cng_test_identity *identity);

/* Whether the process has administrator rights, which the local machine store needs */
int cng_test_is_admin(void);

/* Whether the key of the identity can be exported, which it must not: 1 if it can, 0 if it cannot, -1 if the key cannot
 * be opened, so that nothing is known */
int cng_test_key_is_exportable(const cng_test_identity *identity);
