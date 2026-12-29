#include "cng_store_functions.h"
#include <bcrypt.h>
#include <ncrypt.h>
#include "../../debug.h"

#define DEBUG_LEVEL DEBUG_INFO

/**
 * Helper function to initialize the windows certificate store
 * @param store_ctx Our providers store management context
 * @return One on success, zero on error
 */
int initialize_windows_cert_store(T_CNG_STORE_CTX *store_ctx) {

    DWORD store_location_flag = store_ctx->store_location_flag;

    store_ctx->windows_certificate_store = CertOpenStore(
        CERT_STORE_PROV_SYSTEM_A,                      // Provider type
        0,                                             // Encoding type, not used with CERT_STORE_PROV_SYSTEM
        0,                                             // hCryptProv, must be zero
        store_location_flag|CERT_STORE_READONLY_FLAG,  // Location flag, e.g., CERT_SYSTEM_STORE_LOCAL_MACHINE
        store_ctx->windows_system_store_name           // Store name like "MY", "CA", etc.
    );

    if (store_ctx->windows_certificate_store) {
        debug_printf("STORE> The system store is now open.\n", DEBUG_INFO, DEBUG_LEVEL);
        return 1;
    }
    else {
        debug_printf("STORE> The system store did not open.\n", DEBUG_ERROR, DEBUG_LEVEL);
        return 0;
    }

}


/**
 * Helper function to load another certificate from windows store to our store management
 *
 * No return value, on error or when there are no more certificates we set the cert_store_eof to true
 * @param store_ctx Our providers store management context
 */
void load_another_cert_from_store_into_context(T_CNG_STORE_CTX *store_ctx) {
    store_ctx->prev_cert_ctx = CertEnumCertificatesInStore(store_ctx->windows_certificate_store,
                                                           store_ctx->prev_cert_ctx);
    store_ctx->cert_store_eof = !store_ctx->prev_cert_ctx;
}

/**
 * Translate the kind of a key into an OpenSSL key type name
 *
 * @param type The kind of key
 * @return NULL on unknown or unsupported key type, on success OpenSSL key type name
 */
const char *get_key_algorithm_name(T_CNG_KEY_TYPE type) {
    switch (type) {
        case CNG_KEY_TYPE_RSA:
            return "rsaEncryption";
        case CNG_KEY_TYPE_EC:
            return "EC";
        default:
            return NULL;
    }
}

/**
 * Helper function to get the CNG private key of a certificate
 *
 * @param cert Certificate whose key is wanted
 * @param flags Additional flags for CryptAcquireCertificatePrivateKey
 * @param key Receives the key handle, which the caller has to free
 * @return One on success, zero if the certificate has no usable CNG key
 */
static int acquire_private_key(PCCERT_CONTEXT cert, DWORD flags, NCRYPT_KEY_HANDLE *key) {
    DWORD key_spec;
    BOOL caller_must_free;
    NCRYPT_KEY_HANDLE tmp_key_handle = 0;
    BOOL retval = CryptAcquireCertificatePrivateKey(cert, CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | flags,
                                                    NULL, &tmp_key_handle, &key_spec, &caller_must_free);
    if (retval != TRUE || key_spec != CERT_NCRYPT_KEY_SPEC || caller_must_free != TRUE) {
        if (retval == TRUE && caller_must_free == TRUE) {
            if (key_spec == CERT_NCRYPT_KEY_SPEC) {
                NCryptFreeObject(tmp_key_handle);
            } else {
                CryptReleaseContext(tmp_key_handle, 0);
            }
        }
        return 0;
    }
    *key = tmp_key_handle;
    return 1;
}

/**
 * Helper function to load another private key from windows store to our store management
 *
 * No return value, on error or when there are no more certificates we set the priv_key_store_eof to true
 * Actually we just enumerate certificates but we extract their private keys.
 *
 * @param store_ctx Our providers store management context
 */
int load_another_privkey_from_store_into_context(T_CNG_STORE_CTX *store_ctx) {
    while (!store_ctx->priv_key_store_eof) {
        store_ctx->prev_key_cert_ctx = CertEnumCertificatesInStore(store_ctx->windows_certificate_store,
                                                                   store_ctx->prev_key_cert_ctx);
        store_ctx->priv_key_store_eof = !store_ctx->prev_key_cert_ctx;
        if (store_ctx->priv_key_store_eof) {
            debug_printf("STORE> No more certificates in store to extract private keys from\n", DEBUG_INFO,
                         DEBUG_LEVEL);
            return 0;
        }
        NCRYPT_KEY_HANDLE tmp_key_handle;
        if (!acquire_private_key(store_ctx->prev_key_cert_ctx, 0, &tmp_key_handle)) { continue; }

        T_CNG_KEY_TYPE key_type = cng_key_type_from_handle(tmp_key_handle);
        if (!get_key_algorithm_name(key_type)) {
            debug_printf("STORE> Skipping key that is neither RSA nor EC\n", DEBUG_INFO, DEBUG_LEVEL);
            NCryptFreeObject(tmp_key_handle);
            continue;
        }

        store_ctx->key->windows_key_handle = tmp_key_handle;
        store_ctx->key->key_type = key_type;
        return 1;
    }
    return 0;
}

/**
 * Returns true if arguments for cng_store_open are valid
 *
 * @param provctx provider context
 * @param uri URI from which we load data into our store
 * @return 1 on valid arguments, zero otherwise
 */
int are_store_open_args_ok(void *provctx, const char *uri) {
    if (provctx == NULL || uri == NULL) {
        debug_printf("STORE> Trying to open store with invalid arguments\n", DEBUG_ERROR, DEBUG_LEVEL);
        return 0;
    }
    if (strncmp(uri, "cng://", 6) != 0) {
        debug_printf("STORE> Store opened with invalid URI scheme\n", DEBUG_ERROR, DEBUG_LEVEL);
        return 0;
    }
    return 1;
}

/**
 * Helper function to read a SHA-256 fingerprint written as hexadecimal digits
 *
 * @param hex The text, exactly twice CNG_FINGERPRINT_SIZE hexadecimal digits
 * @param out Receives the fingerprint
 * @return One on success, zero if the text is not a fingerprint
 */
static int parse_fingerprint(const char *hex, BYTE out[CNG_FINGERPRINT_SIZE]) {
    if (strlen(hex) != 2 * CNG_FINGERPRINT_SIZE) { return 0; }
    for (int i = 0; i < CNG_FINGERPRINT_SIZE; ++i) {
        int value = 0;
        for (int j = 0; j < 2; ++j) {
            char c = hex[2 * i + j];
            int digit;
            if (c >= '0' && c <= '9') { digit = c - '0'; }
            else if (c >= 'a' && c <= 'f') { digit = c - 'a' + 10; }
            else if (c >= 'A' && c <= 'F') { digit = c - 'A' + 10; }
            else { return 0; }
            value = value * 16 + digit;
        }
        out[i] = (BYTE) value;
    }
    return 1;
}

int parse_uri_from_store_open(T_CNG_STORE_CTX *store_ctx, const char *uri) {
    if (!uri || strncmp(uri, "cng://", 6) != 0) {
        debug_printf("STORE> Invalid or missing URI scheme\n", DEBUG_ERROR, DEBUG_LEVEL);
        return 0;
    }

    const char* str = uri + 6; // Skip "cng://"
    const char* slash = strchr(str, '/');
    const char* end = slash ? slash : str + strlen(str);
    const char* at_sign = strchr(str, '@');
    if (at_sign && at_sign >= end) { at_sign = NULL; }

    // Extract store name
    char store_name[64] = { 0 };
    if (at_sign) {
        size_t name_len = at_sign - str;
        if (name_len >= sizeof(store_name)) name_len = sizeof(store_name) - 1;
        strncpy(store_name, str, name_len);
    }
    else {
        size_t name_len = end - str;
        if (name_len >= sizeof(store_name)) name_len = sizeof(store_name) - 1;
        strncpy(store_name, str, name_len); // default to the part before the fingerprint
    }

    // Convert store name to uppercase for matching
    for (char* p = store_name; *p; ++p) *p = toupper((unsigned char)*p);

    // Match known store names
    if (strcmp(store_name, "CA") == 0) {
        store_ctx->windows_system_store_name = "CA";
    }
    else if (strcmp(store_name, "MY") == 0) {
        store_ctx->windows_system_store_name = "MY";
    }
    else if (strcmp(store_name, "ROOT") == 0) {
        store_ctx->windows_system_store_name = "ROOT";
    }
    else {
        debug_printf("STORE> Could not parse valid system store name\n", DEBUG_ERROR, DEBUG_LEVEL);
        return 0;
    }

    // Default to CURRENT_USER
    store_ctx->store_location_flag = CERT_SYSTEM_STORE_CURRENT_USER;

    if (at_sign) {
        char location[CNG_STORE_LOCATION_SIZE] = { 0 };
        size_t location_len = end - (at_sign + 1);
        if (location_len >= sizeof(location)) location_len = sizeof(location) - 1;
        strncpy(location, at_sign + 1, location_len);
        if (_stricmp(location, "localmachine") == 0) {
            store_ctx->store_location_flag = CERT_SYSTEM_STORE_LOCAL_MACHINE;
        }
        else if (_stricmp(location, "currentuser") == 0) {
            store_ctx->store_location_flag = CERT_SYSTEM_STORE_CURRENT_USER;
        }
        else {
            debug_printf("STORE> Unsupported store location in URI\n", DEBUG_ERROR, DEBUG_LEVEL);
            return 0;
        }
    }

    // Optional fingerprint of the one certificate to load
    if (slash) {
        if (!parse_fingerprint(slash + 1, store_ctx->fingerprint)) {
            debug_printf("STORE> The fingerprint in URI is not a SHA-256 fingerprint\n", DEBUG_ERROR, DEBUG_LEVEL);
            return 0;
        }
        store_ctx->has_fingerprint = 1;
    }

    return 1;
}

void init_store_ctx(T_CNG_STORE_CTX *store_ctx) {
    store_ctx->prev_cert_ctx = NULL;
    store_ctx->prev_key_cert_ctx = NULL;
    store_ctx->windows_system_store_name = NULL;
    store_ctx->priv_key_store_eof = 0;
    store_ctx->cert_store_eof = 0;
    store_ctx->has_fingerprint = 0;
}

/**
 * Helper function to select the certificate with the fingerprint of the URI, and its private key
 *
 * The enumeration of the store is not used, so other certificates do not matter, whatever their keys.
 * @param store_ctx Our providers store management context
 * @return One on success, zero if there is no such certificate
 */
#ifndef CERT_COMPARE_SHA256_HASH
#define CERT_COMPARE_SHA256_HASH 22
#endif
#ifndef CERT_FIND_SHA256_HASH
#define CERT_FIND_SHA256_HASH (CERT_COMPARE_SHA256_HASH << CERT_COMPARE_SHIFT)
#endif

static int select_certificate_by_fingerprint(T_CNG_STORE_CTX *store_ctx) {
    CRYPT_HASH_BLOB hash = { CNG_FINGERPRINT_SIZE, store_ctx->fingerprint };
    PCCERT_CONTEXT cert = CertFindCertificateInStore(store_ctx->windows_certificate_store,
                                                     X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                     CERT_FIND_SHA256_HASH, &hash, NULL);
    if (cert == NULL) {
        /* Fallback for Windows 10 / Windows 11 <= 23H2 / Server 2016-2022 (< Build 26100)
         * where crypt32.dll does not yet support CERT_FIND_SHA256_HASH. */
        PCCERT_CONTEXT iter = NULL;
        while ((iter = CertEnumCertificatesInStore(store_ctx->windows_certificate_store, iter)) != NULL) {
            BYTE digest[CNG_FINGERPRINT_SIZE];
            DWORD digest_len = sizeof(digest);
            BOOL ok = CertGetCertificateContextProperty(iter, CERT_SHA256_HASH_PROP_ID, digest, &digest_len);
            if (!ok || digest_len != CNG_FINGERPRINT_SIZE) {
                digest_len = sizeof(digest);
                ok = CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL,
                                           iter->pbCertEncoded, iter->cbCertEncoded,
                                           digest, &digest_len);
            }
            if (ok && digest_len == CNG_FINGERPRINT_SIZE &&
                memcmp(digest, store_ctx->fingerprint, CNG_FINGERPRINT_SIZE) == 0) {
                cert = iter;
                break;
            }
        }
    }
    if (cert == NULL) {
        debug_printf("STORE> No certificate with this fingerprint in the store\n", DEBUG_ERROR, DEBUG_LEVEL);
        return 0;
    }
    store_ctx->prev_cert_ctx = cert;
    store_ctx->cert_store_eof = 0;

    NCRYPT_KEY_HANDLE key_handle;
    if (!acquire_private_key(cert, CRYPT_ACQUIRE_SILENT_FLAG, &key_handle)) {
        debug_printf("STORE> The certificate has no usable private key\n", DEBUG_INFO, DEBUG_LEVEL);
        store_ctx->priv_key_store_eof = 1;
        return 1;
    }
    T_CNG_KEY_TYPE key_type = cng_key_type_from_handle(key_handle);
    if (get_key_algorithm_name(key_type)) {
        store_ctx->key->windows_key_handle = key_handle;
        store_ctx->key->key_type = key_type;
    } else {
        NCryptFreeObject(key_handle);
        debug_printf("STORE> The certificate has no usable private key\n", DEBUG_INFO, DEBUG_LEVEL);
        store_ctx->priv_key_store_eof = 1;
    }
    return 1;
}

/**
 * Create a provider side context with data based on URI
 *
 * @param provctx Provider context
 * @param uri URI from which we load data into our store
 * @return Loader context or NULL on error
 */
void *cng_store_open(void *provctx, const char *uri) {
    debug_printf("cng_store_open\n", DEBUG_TRACE, DEBUG_LEVEL);
    if (!are_store_open_args_ok(provctx, uri)) { return NULL; }
    T_CNG_STORE_CTX *store_ctx = (T_CNG_STORE_CTX *) malloc(sizeof(T_CNG_STORE_CTX));
    if (store_ctx == NULL) {
        debug_printf("Could not allocate memory for store context\n", DEBUG_ERROR, DEBUG_LEVEL);
        return NULL;
    }

    init_store_ctx(store_ctx);

    store_ctx->key = cng_keymgmt_new(provctx);
    if (store_ctx->key == NULL) {
        free(store_ctx);
        return NULL;
    }

    if (!parse_uri_from_store_open(store_ctx, uri)) {
        debug_printf("STORE> Could not parse received URI\n", DEBUG_ERROR, DEBUG_LEVEL);
        cng_keymgmt_free(store_ctx->key);
        free(store_ctx);

        return NULL;
    }

    if (!initialize_windows_cert_store(store_ctx)) {
        cng_keymgmt_free(store_ctx->key);
        free(store_ctx);
        return NULL;
    }

    if (store_ctx->has_fingerprint) {
        if (!select_certificate_by_fingerprint(store_ctx)) {
            CertCloseStore(store_ctx->windows_certificate_store, 0);
            cng_keymgmt_free(store_ctx->key);
            free(store_ctx);
            return NULL;
        }
        return store_ctx;
    }


    /* Prepare for loading certificates */
    /* We do not check return value, if there are no keys we'll simply set eof */
    debug_printf("STORE> Trying to preload certificates from store.\n", DEBUG_INFO, DEBUG_LEVEL);
    load_another_cert_from_store_into_context(store_ctx);
    if (store_ctx->cert_store_eof) {
        debug_printf("STORE> No certificates were found in the store when opening it.\n", DEBUG_INFO, DEBUG_LEVEL);
    }
    /* Same story as with certificates */
    debug_printf("STORE> Trying to preload private keys from store.\n", DEBUG_INFO, DEBUG_LEVEL);
    load_another_privkey_from_store_into_context(store_ctx);
    if (store_ctx->priv_key_store_eof) {
        debug_printf("STORE> No private keys were found in the store when opening it.\n", DEBUG_INFO, DEBUG_LEVEL);
    }
    return store_ctx;
}

/**
 *  Return a constant array of descriptor OSSL_PARAM,
 *  for parameters that OSSL_FUNC_store_set_ctx_params() can handle
 *
 * @param provctx Provider context
 * @return Array of descriptors OSSL_FUNC_store_set_ctx_params() can handle
 */
const OSSL_PARAM *cng_store_settable_ctx_params(void *provctx) {
    debug_printf("cng_store_settable_ctx_params\n", DEBUG_TRACE, DEBUG_LEVEL);
    return NULL;
}

/**
 *  Set additional parameters, such as what kind of data to expect,
 *  search criteria, and so on.
 *
 *  Passing params as NULL should return true
 *
 * @param loaderctx
 * @param params
 * @return True on success
 */
int cng_store_set_ctx_params(void *loaderctx, const OSSL_PARAM params[]) {
    debug_printf("cng_store_set_ctx_params\n", DEBUG_TRACE, DEBUG_LEVEL);
    const OSSL_PARAM *p;

    T_CNG_STORE_CTX *store_ctx = loaderctx;

    if (params == NULL) {
        return 1;
    }

    if ((p = OSSL_PARAM_locate_const(params, OSSL_STORE_PARAM_EXPECT))) {
        int param_type = *(int *) p->data;
        //debug_printf("CORE EXPECTS A PARAMETER OF TYPE %d\n", param_type);
        store_ctx->expected_parameter_type = param_type;
    }

    // Other possible values: OSSL_STORE_PARAM_SUBJECT, OSSL_STORE_PARAM_ISSUER, OSSL_STORE_PARAM_SERIAL
    // OSSL_STORE_PARAM_DIGEST, OSSL_STORE_PARAM_FINGERPRINT, OSSL_STORE_PARAM_ALIAS, OSSL_STORE_PARAM_PROPERTIES
    // OSSL_STORE_PARAM_INPUT_TYPE
    return 1;
}

/**
 * Pass the certificate data from our context to an OpenSSL format
 *
 * @param store_ctx Our providers store management context
 * @param object_cb Function to callback with the stores data
 * @param object_cbarg Additional arguments for the callback
 */
void load_another_cert(T_CNG_STORE_CTX *store_ctx, OSSL_CALLBACK *object_cb, void *object_cbarg) {
    static const int object_type_cert = OSSL_OBJECT_CERT;
    OSSL_PARAM cert_params[] = {
            OSSL_PARAM_int(OSSL_OBJECT_PARAM_TYPE, (int *) &object_type_cert),
            OSSL_PARAM_octet_string(OSSL_OBJECT_PARAM_DATA,
                                    store_ctx->prev_cert_ctx->pbCertEncoded,
                                    store_ctx->prev_cert_ctx->cbCertEncoded),
            OSSL_PARAM_END
    };
    object_cb(cert_params, object_cbarg);
    if (store_ctx->has_fingerprint) {
        /* The certificate selected by fingerprint is the only one */
        CertFreeCertificateContext(store_ctx->prev_cert_ctx);
        store_ctx->prev_cert_ctx = NULL;
        store_ctx->cert_store_eof = 1;
        return;
    }
    store_ctx->prev_cert_ctx = CertEnumCertificatesInStore(store_ctx->windows_certificate_store,
                                                           store_ctx->prev_cert_ctx);
    if (!store_ctx->prev_cert_ctx) {
        store_ctx->cert_store_eof = 1;
    }
}

/**
 * Pass the private key data from our context to an OpenSSL format
 *
 * If we have an object reference, we must have a data type  - store_result.c:196
 * @param store_ctx Our providers store management context
 * @param object_cb Function to callback with the stores data
 * @param object_cbarg Additional arguments for the callback
 */
int load_another_private_key(T_CNG_STORE_CTX *store_ctx, OSSL_CALLBACK *object_cb, void *object_cbarg) {
    /* Sanity check */
    if (store_ctx->priv_key_store_eof) { return 0; }

    const char *keytype = get_key_algorithm_name(store_ctx->key->key_type);
    static const int object_type_pkey = OSSL_OBJECT_PKEY;
    OSSL_PARAM privkey_params[] = {
            /* This can be a OSSL_OBJECT_PARAM_REFERENCE instead of OSSL_OBJECT_PARAM_DATA */
            OSSL_PARAM_int(OSSL_OBJECT_PARAM_TYPE, (int *) &object_type_pkey),
            /* When given the string length 0, OSSL_PARAM_utf8_string() figures out the real length */
            OSSL_PARAM_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, (char *) keytype, 0),
            OSSL_PARAM_octet_string(OSSL_OBJECT_PARAM_REFERENCE, store_ctx->key, sizeof(T_CNG_KEYMGMT_KEYDATA)),
            /* Use this to send the private key directly as DER data, no need for signature algorithms later
             * OSSL_PARAM_octet_string(OSSL_OBJECT_PARAM_DATA, cng2_client_private_key_der,
             * cng2_client_private_key_der_len),
             * OSSL_PARAM_utf8_string(OSSL_OBJECT_PARAM_DATA_STRUCTURE, "PrivateKeyInfo", 15) */
            OSSL_PARAM_END
    };
    if (!object_cb(privkey_params, object_cbarg)) {
        return 0;
    }

    /* The callback made its own copy of the key */
    NCryptFreeObject(store_ctx->key->windows_key_handle);
    store_ctx->key->windows_key_handle = 0;

    if (store_ctx->has_fingerprint) {
        /* The key of the certificate selected by fingerprint is the only one */
        store_ctx->priv_key_store_eof = 1;
        return 1;
    }

    /* We do not check return value, in case of error we set eof flag */
    debug_printf("STORE> Preloading private key for future use\n", DEBUG_INFO, DEBUG_LEVEL);
    load_another_privkey_from_store_into_context(store_ctx);

    return 1;
}

/**
 * Load the next object from the URI opened by OSSL_FUNC_store_open(),
 * creates an object abstraction for it,
 * and calls object_cb with it as well as object_cbarg.
 * object_cb will then interpret the object abstraction
 * and do what it can to wrap it or decode it into an OpenSSL structure.
 * In case a passphrase needs to be prompted to unlock an object,
 * pw_cb should be called.
 *
 * @param loaderctx Loader context
 * @param object_cb Object callback
 * @param object_cbarg Object callback arguemnts
 * @param pw_cb Password callback
 * @param pw_cbarg Password callback arguments
 * @return If operation was a success
 */
int cng_store_load(void *loaderctx,
                   OSSL_CALLBACK *object_cb, /* store_result.c ossl_store_handle_load_result */
                   void *object_cbarg, /* store_lib.c load_data OSSL_STORE_INFO * */
                   OSSL_PASSPHRASE_CALLBACK *pw_cb, /* store_lib.c ossl_pw_passphrase_callback_dec */
                   void *pw_cbarg /* store_lib.c &ctx->pwdata */
) {
    debug_printf("cng_store_load\n", DEBUG_TRACE, DEBUG_LEVEL);
    T_CNG_STORE_CTX *store_ctx = loaderctx;

    /* This is only suggested to use to optimize searching */
    /*
    switch (store_ctx->expected_parameter_type) {
        case OSSL_STORE_INFO_NAME:
            break;
        case OSSL_STORE_INFO_PARAMS:
            break;
        case OSSL_STORE_INFO_PUBKEY:
            break;
        case OSSL_STORE_INFO_PKEY:
            load_another_pkey(store_ctx, object_cb, object_cbarg);
            break;
        case OSSL_STORE_INFO_CERT:
            load_another_cert(store_ctx, object_cb, object_cbarg);
            break;
        case OSSL_STORE_INFO_CRL:
            break;
        default:
            debug_printf("IT IS IMPOLITE TO LOAD WITHOUT SETTING EXPECTATIONS\n");
            load_another_cert(store_ctx, object_cb, object_cbarg);
            return 1;
    }
     */
    if (store_ctx->expected_parameter_type != OSSL_STORE_INFO_CERT && !store_ctx->expected_parameter_type) {
        debug_printf("STORE> Core asked for something else than a certificate while loading.", DEBUG_TRACE,
                     DEBUG_LEVEL);
    }
    if (!store_ctx->cert_store_eof) {
        load_another_cert(store_ctx, object_cb, object_cbarg);
        /* when there is a certificate, we cannot fail this query */
        return 1;
    }
    if (!store_ctx->priv_key_store_eof) {
        return load_another_private_key(store_ctx, object_cb, object_cbarg);
    }
    return 0;
}

/**
 * Indicates if the end of the set of objects from the URI has been
 * reached. When that happens, there's no point trying to do any
 * further loading
 *
 * @param loaderctx Loader context
 * @return True if operation was success
 */
int cng_store_eof(void *loaderctx) {
    debug_printf("cng_store_eof\n", DEBUG_TRACE, DEBUG_LEVEL);
    T_CNG_STORE_CTX *store_ctx = loaderctx;
    return (store_ctx->cert_store_eof && store_ctx->priv_key_store_eof); //Or any other eof flag
}

/**
 * Free loader context
 * @param loaderctx Loader context
 * @return True if operation was success
 */
int cng_store_close(void *loaderctx) {
    T_CNG_STORE_CTX *store_ctx = (T_CNG_STORE_CTX *) loaderctx;
    debug_printf("cng_store_close\n", DEBUG_TRACE, DEBUG_LEVEL);
    if (store_ctx->prev_cert_ctx) { CertFreeCertificateContext(store_ctx->prev_cert_ctx); }
    if (store_ctx->prev_key_cert_ctx) { CertFreeCertificateContext(store_ctx->prev_key_cert_ctx); }
    BOOL cs = CertCloseStore(store_ctx->windows_certificate_store, 0);
    if (cs != TRUE) { return 0; }
    cng_keymgmt_free(store_ctx->key);
    free(store_ctx);
    return 1;
}


const OSSL_DISPATCH cng_store_functions[] = {
        {OSSL_FUNC_STORE_OPEN,                (void (*)(void)) cng_store_open},
        {OSSL_FUNC_STORE_SETTABLE_CTX_PARAMS, (void (*)(void)) cng_store_settable_ctx_params},
        {OSSL_FUNC_STORE_SET_CTX_PARAMS,      (void (*)(void)) cng_store_set_ctx_params},
        {OSSL_FUNC_STORE_LOAD,                (void (*)(void)) cng_store_load},
        {OSSL_FUNC_STORE_EOF,                 (void (*)(void)) cng_store_eof},
        {OSSL_FUNC_STORE_CLOSE,               (void (*)) cng_store_close},
        {0, NULL}
};
