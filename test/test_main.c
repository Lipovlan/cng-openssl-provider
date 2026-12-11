/*
 * Tests of the CNG provider. They create keys and certificates in the Windows certificate store, use them through the
 * provider and remove them again. Run the program without arguments to run every test, or give the names of tests.
 *
 * The provider is found through the environment variable OPENSSL_MODULES.
 */

#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/store.h>
#include <openssl/x509.h>

#include "test_win.h"

#define TEST_PASS 0
#define TEST_FAIL 1
#define TEST_SKIP 77

#define CHECK(condition)                                                                   \
    do {                                                                                   \
        if (!(condition)) {                                                                \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition);  \
            ERR_print_errors_fp(stderr);                                                   \
            result = TEST_FAIL;                                                            \
            goto end;                                                                      \
        }                                                                                  \
    } while (0)

/* What a store delivered */
typedef struct {
    int cert_count;
    int key_count;
    X509 *cert;
    EVP_PKEY *pkey;
} loaded;

static void loaded_free(loaded *l) {
    X509_free(l->cert);
    EVP_PKEY_free(l->pkey);
    memset(l, 0, sizeof(*l));
}

/* Read everything the store of the URI has. Returns 0 if the store does not open. */
static int load_store(const char *uri, loaded *l) {
    memset(l, 0, sizeof(*l));
    OSSL_STORE_CTX *store = OSSL_STORE_open_ex(uri, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    if (store == NULL) { return 0; }
    while (!OSSL_STORE_eof(store)) {
        OSSL_STORE_INFO *info = OSSL_STORE_load(store);
        if (info == NULL) { break; }
        switch (OSSL_STORE_INFO_get_type(info)) {
            case OSSL_STORE_INFO_CERT:
                if (l->cert == NULL) { l->cert = OSSL_STORE_INFO_get1_CERT(info); }
                l->cert_count++;
                break;
            case OSSL_STORE_INFO_PKEY:
                if (l->pkey == NULL) { l->pkey = OSSL_STORE_INFO_get1_PKEY(info); }
                l->key_count++;
                break;
            default:
                break;
        }
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(store);
    return 1;
}

static void make_uri(char *uri, size_t size, const char *location, const char *fingerprint) {
    snprintf(uri, size, "cng://MY@%s/%s", location, fingerprint);
}

/* The certificate that the store delivered is the one that was made */
static int is_the_certificate(const loaded *l, const cng_test_identity *identity) {
    unsigned long der_length;
    const unsigned char *der = cng_test_identity_der(identity, &der_length);
    unsigned char *loaded_der = NULL;
    int length = i2d_X509(l->cert, &loaded_der);
    int same = length > 0 && (unsigned long) length == der_length && memcmp(loaded_der, der, der_length) == 0;
    OPENSSL_free(loaded_der);
    return same;
}

/* What the provider has to tell about a key it delivers */
typedef struct {
    enum cng_test_key_type type;
    const char *key_type_name;
    int bits;
    int max_size;
    const char *group;
} key_case;

static const key_case rsa_2048 = {CNG_TEST_RSA_2048, "RSA", 2048, 256, NULL};
static const key_case rsa_3072 = {CNG_TEST_RSA_3072, "RSA", 3072, 384, NULL};
static const key_case p256 = {CNG_TEST_P256, "EC", 256, 72, "P-256"};
static const key_case p384 = {CNG_TEST_P384, "EC", 384, 104, "P-384"};
static const key_case p521 = {CNG_TEST_P521, "EC", 521, 139, "P-521"};

static int fingerprint_lookup(const key_case *kc, int machine) {
    int result = TEST_PASS;
    char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1];
    char uri[160];
    loaded l = {0};
    cng_test_identity *identity = NULL;

    if (machine && !cng_test_is_admin()) { return TEST_SKIP; }
    identity = cng_test_identity_create(kc->type, machine);
    CHECK(identity != NULL);
    CHECK(!cng_test_key_is_exportable(identity));

    cng_test_identity_fingerprint_hex(identity, hex);
    make_uri(uri, sizeof(uri), machine ? "localmachine" : "currentuser", hex);
    CHECK(load_store(uri, &l));
    CHECK(l.cert_count == 1);
    CHECK(l.key_count == 1);
    CHECK(is_the_certificate(&l, identity));
    CHECK(EVP_PKEY_is_a(l.pkey, kc->key_type_name));
    CHECK(EVP_PKEY_get_bits(l.pkey) == kc->bits);
    CHECK(EVP_PKEY_get_size(l.pkey) == kc->max_size);
    if (kc->group != NULL) {
        char group[32];
        CHECK(EVP_PKEY_get_group_name(l.pkey, group, sizeof(group), NULL));
        CHECK(strcmp(group, kc->group) == 0);
    }
    /* The key of the store and the key in the certificate are the same */
    CHECK(EVP_PKEY_eq(l.pkey, X509_get0_pubkey(l.cert)) == 1);

end:
    loaded_free(&l);
    cng_test_identity_destroy(identity);
    return result;
}

static int test_fingerprint_rsa_2048_current_user(void) { return fingerprint_lookup(&rsa_2048, 0); }
static int test_fingerprint_rsa_3072_current_user(void) { return fingerprint_lookup(&rsa_3072, 0); }
static int test_fingerprint_rsa_local_machine(void) { return fingerprint_lookup(&rsa_2048, 1); }
static int test_fingerprint_p256_current_user(void) { return fingerprint_lookup(&p256, 0); }
static int test_fingerprint_p384_current_user(void) { return fingerprint_lookup(&p384, 0); }
static int test_fingerprint_p521_current_user(void) { return fingerprint_lookup(&p521, 0); }
static int test_fingerprint_p256_local_machine(void) { return fingerprint_lookup(&p256, 1); }

static int test_fingerprint_upper_case(void) {
    int result = TEST_PASS;
    char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1];
    char uri[160];
    loaded l = {0};
    cng_test_identity *identity = cng_test_identity_create(CNG_TEST_RSA_2048, 0);

    CHECK(identity != NULL);
    cng_test_identity_fingerprint_hex(identity, hex);
    for (char *c = hex; *c; ++c) { if (*c >= 'a' && *c <= 'f') { *c = *c - 'a' + 'A'; } }
    make_uri(uri, sizeof(uri), "currentuser", hex);
    CHECK(load_store(uri, &l));
    CHECK(l.cert_count == 1 && l.key_count == 1);

end:
    loaded_free(&l);
    cng_test_identity_destroy(identity);
    return result;
}

static int test_fingerprint_not_found(void) {
    int result = TEST_PASS;
    loaded l = {0};
    char uri[160];
    char zeros[2 * CNG_TEST_FINGERPRINT_SIZE + 1];

    memset(zeros, '0', sizeof(zeros) - 1);
    zeros[sizeof(zeros) - 1] = '\0';
    make_uri(uri, sizeof(uri), "currentuser", zeros);
    CHECK(!load_store(uri, &l));

end:
    loaded_free(&l);
    return result;
}

static int test_fingerprint_malformed(void) {
    int result = TEST_PASS;
    loaded l = {0};
    char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1];
    char uri[200];
    cng_test_identity *identity = cng_test_identity_create(CNG_TEST_RSA_2048, 0);

    CHECK(identity != NULL);
    cng_test_identity_fingerprint_hex(identity, hex);

    /* too short, too long, not hexadecimal, empty */
    hex[2 * CNG_TEST_FINGERPRINT_SIZE - 1] = '\0';
    make_uri(uri, sizeof(uri), "currentuser", hex);
    CHECK(!load_store(uri, &l));
    cng_test_identity_fingerprint_hex(identity, hex);
    make_uri(uri, sizeof(uri), "currentuser", hex);
    strcat_s(uri, sizeof(uri), "00");
    CHECK(!load_store(uri, &l));
    make_uri(uri, sizeof(uri), "currentuser", hex);
    uri[strlen(uri) - 1] = 'g';
    CHECK(!load_store(uri, &l));
    CHECK(!load_store("cng://MY@currentuser/", &l));
    /* an unknown location with a valid fingerprint */
    cng_test_identity_fingerprint_hex(identity, hex);
    make_uri(uri, sizeof(uri), "nowhere", hex);
    CHECK(!load_store(uri, &l));

end:
    loaded_free(&l);
    cng_test_identity_destroy(identity);
    return result;
}

/* The case of a store with a certificate whose key is gone: selecting by fingerprint does not look at it */
static int test_fingerprint_with_certificate_without_key(void) {
    int result = TEST_PASS;
    loaded l = {0};
    char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1];
    char uri[160];
    cng_test_identity *good = cng_test_identity_create(CNG_TEST_RSA_2048, 0);
    cng_test_identity *orphan = cng_test_identity_create(CNG_TEST_RSA_2048, 0);

    CHECK(good != NULL && orphan != NULL);
    cng_test_identity_delete_key(orphan);

    cng_test_identity_fingerprint_hex(good, hex);
    make_uri(uri, sizeof(uri), "currentuser", hex);
    CHECK(load_store(uri, &l));
    CHECK(l.cert_count == 1 && l.key_count == 1);
    CHECK(is_the_certificate(&l, good));
    loaded_free(&l);

    /* the certificate without a key is delivered, without a key */
    cng_test_identity_fingerprint_hex(orphan, hex);
    make_uri(uri, sizeof(uri), "currentuser", hex);
    CHECK(load_store(uri, &l));
    CHECK(l.cert_count == 1 && l.key_count == 0);
    CHECK(is_the_certificate(&l, orphan));

end:
    loaded_free(&l);
    cng_test_identity_destroy(good);
    cng_test_identity_destroy(orphan);
    return result;
}

static const struct {
    const char *name;
    int (*run)(void);
} tests[] = {
    {"fingerprint_rsa_2048_current_user", test_fingerprint_rsa_2048_current_user},
    {"fingerprint_rsa_3072_current_user", test_fingerprint_rsa_3072_current_user},
    {"fingerprint_rsa_local_machine", test_fingerprint_rsa_local_machine},
    {"fingerprint_p256_current_user", test_fingerprint_p256_current_user},
    {"fingerprint_p384_current_user", test_fingerprint_p384_current_user},
    {"fingerprint_p521_current_user", test_fingerprint_p521_current_user},
    {"fingerprint_p256_local_machine", test_fingerprint_p256_local_machine},
    {"fingerprint_upper_case", test_fingerprint_upper_case},
    {"fingerprint_not_found", test_fingerprint_not_found},
    {"fingerprint_malformed", test_fingerprint_malformed},
    {"fingerprint_with_certificate_without_key", test_fingerprint_with_certificate_without_key},
};

int main(int argc, char **argv) {
    int failed = 0, skipped = 0, run = 0;

    if (OSSL_PROVIDER_load(NULL, "default") == NULL || OSSL_PROVIDER_load(NULL, "cng_provider") == NULL) {
        fprintf(stderr, "Cannot load the providers; OPENSSL_MODULES has to name the folder of cng_provider.dll\n");
        ERR_print_errors_fp(stderr);
        return TEST_FAIL;
    }
    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
        if (argc > 1) {
            int wanted = 0;
            for (int a = 1; a < argc; ++a) { if (strcmp(argv[a], tests[i].name) == 0) { wanted = 1; } }
            if (!wanted) { continue; }
        }
        int r = tests[i].run();
        run++;
        if (r == TEST_SKIP) {
            skipped++;
            printf("SKIP %s\n", tests[i].name);
        } else if (r == TEST_PASS) {
            printf("PASS %s\n", tests[i].name);
        } else {
            failed++;
            printf("FAIL %s\n", tests[i].name);
        }
    }
    printf("%d run, %d failed, %d skipped\n", run, failed, skipped);
    return failed ? TEST_FAIL : TEST_PASS;
}
