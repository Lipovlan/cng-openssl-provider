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
#include <openssl/ssl.h>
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
static const key_case p256 = {CNG_TEST_P256, "EC", 256, 72, "prime256v1"};
static const key_case p384 = {CNG_TEST_P384, "EC", 384, 104, "secp384r1"};
static const key_case p521 = {CNG_TEST_P521, "EC", 521, 139, "secp521r1"};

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


/* Sign with the key of the store, verify with the public key of the certificate in the default provider */
static int sign_and_verify(const key_case *kc, const char *digest, int machine) {
    int result = TEST_PASS;
    static const unsigned char part1[] = "The data to be signed, ";
    static const unsigned char part2[] = "in two parts.";
    char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1];
    char uri[160];
    loaded l = {0};
    cng_test_identity *identity = NULL;
    EVP_MD_CTX *sign_ctx = NULL, *verify_ctx = NULL;
    unsigned char *signature = NULL;
    size_t signature_size = 0;

    if (machine && !cng_test_is_admin()) { return TEST_SKIP; }
    identity = cng_test_identity_create(kc->type, machine);
    CHECK(identity != NULL);
    cng_test_identity_fingerprint_hex(identity, hex);
    make_uri(uri, sizeof(uri), machine ? "localmachine" : "currentuser", hex);
    CHECK(load_store(uri, &l));
    CHECK(l.pkey != NULL);

    sign_ctx = EVP_MD_CTX_new();
    CHECK(sign_ctx != NULL);
    CHECK(EVP_DigestSignInit_ex(sign_ctx, NULL, digest, NULL, NULL, l.pkey, NULL) == 1);
    CHECK(EVP_DigestSignUpdate(sign_ctx, part1, sizeof(part1) - 1) == 1);
    CHECK(EVP_DigestSignUpdate(sign_ctx, part2, sizeof(part2) - 1) == 1);
    CHECK(EVP_DigestSignFinal(sign_ctx, NULL, &signature_size) == 1);
    CHECK(signature_size >= 8);
    signature = OPENSSL_malloc(signature_size);
    CHECK(signature != NULL);
    CHECK(EVP_DigestSignFinal(sign_ctx, signature, &signature_size) == 1);

    verify_ctx = EVP_MD_CTX_new();
    CHECK(verify_ctx != NULL);
    CHECK(EVP_DigestVerifyInit_ex(verify_ctx, NULL, digest, NULL, "provider=default", X509_get0_pubkey(l.cert),
                                  NULL) == 1);
    CHECK(EVP_DigestVerifyUpdate(verify_ctx, part1, sizeof(part1) - 1) == 1);
    CHECK(EVP_DigestVerifyUpdate(verify_ctx, part2, sizeof(part2) - 1) == 1);
    CHECK(EVP_DigestVerifyFinal(verify_ctx, signature, signature_size) == 1);
    EVP_MD_CTX_free(verify_ctx);
    verify_ctx = NULL;

    /* The signature does not verify with other data */
    verify_ctx = EVP_MD_CTX_new();
    CHECK(verify_ctx != NULL);
    CHECK(EVP_DigestVerifyInit_ex(verify_ctx, NULL, digest, NULL, "provider=default", X509_get0_pubkey(l.cert),
                                  NULL) == 1);
    CHECK(EVP_DigestVerifyUpdate(verify_ctx, part1, sizeof(part1) - 1) == 1);
    CHECK(EVP_DigestVerifyFinal(verify_ctx, signature, signature_size) != 1);
    ERR_clear_error();

end:
    EVP_MD_CTX_free(sign_ctx);
    EVP_MD_CTX_free(verify_ctx);
    OPENSSL_free(signature);
    loaded_free(&l);
    cng_test_identity_destroy(identity);
    return result;
}

#define SIGN_TEST(name, kc, digest, machine) \
    static int test_sign_##name(void) { return sign_and_verify(&kc, digest, machine); }

SIGN_TEST(rsa_2048_sha256, rsa_2048, "SHA256", 0)
SIGN_TEST(rsa_2048_sha384, rsa_2048, "SHA384", 0)
SIGN_TEST(rsa_2048_sha512, rsa_2048, "SHA512", 0)
SIGN_TEST(rsa_3072_sha256, rsa_3072, "SHA256", 0)
SIGN_TEST(p256_sha256, p256, "SHA256", 0)
SIGN_TEST(p256_sha384, p256, "SHA384", 0)
SIGN_TEST(p256_sha512, p256, "SHA512", 0)
SIGN_TEST(p384_sha256, p384, "SHA256", 0)
SIGN_TEST(p384_sha384, p384, "SHA384", 0)
SIGN_TEST(p384_sha512, p384, "SHA512", 0)
SIGN_TEST(p521_sha256, p521, "SHA256", 0)
SIGN_TEST(p521_sha384, p521, "SHA384", 0)
SIGN_TEST(p521_sha512, p521, "SHA512", 0)
SIGN_TEST(p256_sha256_local_machine, p256, "SHA256", 1)
SIGN_TEST(rsa_2048_sha256_local_machine, rsa_2048, "SHA256", 1)

/* The data that a handshake is made of, one side of it */
typedef struct {
    cng_test_identity *identity;
    loaded l;
    SSL_CTX *ctx;
    SSL *ssl;
    int done;
} side;

static void side_free(side *x) {
    SSL_free(x->ssl);
    SSL_CTX_free(x->ctx);
    loaded_free(&x->l);
    cng_test_identity_destroy(x->identity);
    memset(x, 0, sizeof(*x));
}

/* Create a certificate with its key in the store, load it through the provider and use it in a TLS context */
static int side_setup(side *x, const SSL_METHOD *method, const key_case *kc, int machine, int version) {
    char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1];
    char uri[160];
    x->identity = cng_test_identity_create(kc->type, machine);
    if (x->identity == NULL) { return 0; }
    cng_test_identity_fingerprint_hex(x->identity, hex);
    make_uri(uri, sizeof(uri), machine ? "localmachine" : "currentuser", hex);
    if (!load_store(uri, &x->l) || x->l.cert == NULL || x->l.pkey == NULL) { return 0; }
    x->ctx = SSL_CTX_new(method);
    if (x->ctx == NULL) { return 0; }
    if (!SSL_CTX_set_min_proto_version(x->ctx, version) || !SSL_CTX_set_max_proto_version(x->ctx, version)) {
        return 0;
    }
    if (SSL_CTX_use_certificate(x->ctx, x->l.cert) != 1) { return 0; }
    if (SSL_CTX_use_PrivateKey(x->ctx, x->l.pkey) != 1) { return 0; }
    if (SSL_CTX_check_private_key(x->ctx) != 1) { return 0; }
    /* Both sides trust the certificate of the other one, which is self-signed */
    SSL_CTX_set_verify(x->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    x->ssl = SSL_new(x->ctx);
    return x->ssl != NULL;
}

/* Returns 1 when the handshake step went on or finished, 0 on an error */
static int handshake_step(side *x) {
    if (x->done) { return 1; }
    int r = SSL_do_handshake(x->ssl);
    if (r == 1) {
        x->done = 1;
        return 1;
    }
    int error = SSL_get_error(x->ssl, r);
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static int tls_handshake(const key_case *server_kc, const key_case *client_kc, int version, int machine) {
    int result = TEST_PASS;
    side server = {0}, client = {0};
    BIO *server_bio = NULL, *client_bio = NULL;
    char buffer[8];

    if (machine && !cng_test_is_admin()) { return TEST_SKIP; }
    CHECK(side_setup(&server, TLS_server_method(), server_kc, machine, version));
    CHECK(side_setup(&client, TLS_client_method(), client_kc, 0, version));
    CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(server.ctx), client.l.cert) == 1);
    CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(client.ctx), server.l.cert) == 1);

    CHECK(BIO_new_bio_pair(&server_bio, 0, &client_bio, 0) == 1);
    SSL_set_bio(server.ssl, server_bio, server_bio);
    SSL_set_bio(client.ssl, client_bio, client_bio);
    server_bio = client_bio = NULL;
    SSL_set_accept_state(server.ssl);
    SSL_set_connect_state(client.ssl);

    for (int i = 0; i < 100 && !(server.done && client.done); ++i) {
        CHECK(handshake_step(&client));
        CHECK(handshake_step(&server));
    }
    CHECK(server.done && client.done);
    CHECK(SSL_version(client.ssl) == version);

    /* Each side saw the certificate of the other, so both keys signed */
    X509 *seen_by_client = SSL_get1_peer_certificate(client.ssl);
    X509 *seen_by_server = SSL_get1_peer_certificate(server.ssl);
    int same = seen_by_client != NULL && seen_by_server != NULL && X509_cmp(seen_by_client, server.l.cert) == 0
               && X509_cmp(seen_by_server, client.l.cert) == 0;
    X509_free(seen_by_client);
    X509_free(seen_by_server);
    CHECK(same);

    /* Data goes through in both directions */
    CHECK(SSL_write(client.ssl, "ping", 4) == 4);
    CHECK(SSL_read(server.ssl, buffer, sizeof(buffer)) == 4 && memcmp(buffer, "ping", 4) == 0);
    CHECK(SSL_write(server.ssl, "pong", 4) == 4);
    CHECK(SSL_read(client.ssl, buffer, sizeof(buffer)) == 4 && memcmp(buffer, "pong", 4) == 0);

end:
    side_free(&server);
    side_free(&client);
    return result;
}

#define HANDSHAKE_TEST(name, server_kc, client_kc, version, machine) \
    static int test_tls_##name(void) { return tls_handshake(&server_kc, &client_kc, version, machine); }

HANDSHAKE_TEST(rsa_tls12, rsa_2048, rsa_2048, TLS1_2_VERSION, 0)
HANDSHAKE_TEST(rsa_tls13, rsa_2048, rsa_2048, TLS1_3_VERSION, 0)
HANDSHAKE_TEST(p256_tls12, p256, p256, TLS1_2_VERSION, 0)
HANDSHAKE_TEST(p256_tls13, p256, p256, TLS1_3_VERSION, 0)
HANDSHAKE_TEST(p384_tls12, p384, p384, TLS1_2_VERSION, 0)
HANDSHAKE_TEST(p384_tls13, p384, p384, TLS1_3_VERSION, 0)
HANDSHAKE_TEST(p521_tls12, p521, p521, TLS1_2_VERSION, 0)
HANDSHAKE_TEST(p521_tls13, p521, p521, TLS1_3_VERSION, 0)
HANDSHAKE_TEST(ec_server_rsa_client_tls13, p256, rsa_2048, TLS1_3_VERSION, 0)
HANDSHAKE_TEST(rsa_server_ec_client_tls12, rsa_2048, p256, TLS1_2_VERSION, 0)
HANDSHAKE_TEST(p256_tls13_machine_server, p256, p256, TLS1_3_VERSION, 1)
HANDSHAKE_TEST(rsa_tls12_machine_server, rsa_2048, rsa_2048, TLS1_2_VERSION, 1)

#define T(name) {#name, test_##name}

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
    T(sign_rsa_2048_sha256), T(sign_rsa_2048_sha384), T(sign_rsa_2048_sha512), T(sign_rsa_3072_sha256),
    T(sign_p256_sha256), T(sign_p256_sha384), T(sign_p256_sha512),
    T(sign_p384_sha256), T(sign_p384_sha384), T(sign_p384_sha512),
    T(sign_p521_sha256), T(sign_p521_sha384), T(sign_p521_sha512),
    T(sign_p256_sha256_local_machine), T(sign_rsa_2048_sha256_local_machine),
    T(tls_rsa_tls12), T(tls_rsa_tls13), T(tls_p256_tls12), T(tls_p256_tls13), T(tls_p384_tls12), T(tls_p384_tls13),
    T(tls_p521_tls12), T(tls_p521_tls13), T(tls_ec_server_rsa_client_tls13), T(tls_rsa_server_ec_client_tls12),
    T(tls_p256_tls13_machine_server), T(tls_rsa_tls12_machine_server),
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
