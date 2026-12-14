#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
#include <ncrypt.h>
#include <openssl/ec.h>
#include "cng_keymgmt_functions.h"

#define DEBUG_LEVEL DEBUG_ERROR

/**
 * Helper function to duplicate key handles since NCrypt does not provide this functionality
 * @param old_key_handle Old key handle
 * @param new_key_handle New key handle
 * @return One on success, zero on error
 */
int duplicate_key_handle(const NCRYPT_KEY_HANDLE *old_key_handle, NCRYPT_KEY_HANDLE *new_key_handle) {

    /* Get key type flags */
    DWORD key_type_flags;
    DWORD key_type_flags_expected_len = 0;
    SECURITY_STATUS ss2 = NCryptGetProperty(*old_key_handle, NCRYPT_KEY_TYPE_PROPERTY, (PBYTE) &key_type_flags,
                                            sizeof(key_type_flags), &key_type_flags_expected_len, 0);
    if (ss2 != ERROR_SUCCESS || sizeof(key_type_flags) != key_type_flags_expected_len) {
        return 0;
    }

    /* Get key provider */
    NCRYPT_PROV_HANDLE key_provider_handle;
    DWORD key_provider_handle_expected_len = 0;
    ss2 = NCryptGetProperty(*old_key_handle, NCRYPT_PROVIDER_HANDLE_PROPERTY, (PBYTE) &key_provider_handle,
                            sizeof(key_provider_handle), &key_provider_handle_expected_len, 0);
    if (ss2 != ERROR_SUCCESS || sizeof(key_provider_handle) != key_provider_handle_expected_len) {
        return 0;
    }

    /* Get key name */
    LPWSTR key_name = NULL;
    DWORD key_name_len = 0;
    DWORD key_name_expected_len = 0;
    ss2 = NCryptGetProperty(*old_key_handle, NCRYPT_NAME_PROPERTY, (PBYTE) key_name, key_name_len,
                            &key_name_expected_len, 0);
    if (ss2 != ERROR_SUCCESS) {
        return 0;
    }
    key_name = malloc(key_name_expected_len);
    key_name_len = key_name_expected_len;
    ss2 = NCryptGetProperty(*old_key_handle, NCRYPT_NAME_PROPERTY, (PBYTE) key_name, key_name_len,
                            &key_name_expected_len, 0);
    if (ss2 != ERROR_SUCCESS) {
        free(key_name);
        return 0;
    }

    /* open key again */
    ss2 = NCryptOpenKey(key_provider_handle, new_key_handle, key_name, 0, key_type_flags);
    free(key_name);
    return (ss2 == ERROR_SUCCESS);
}

/**
 * Return bits of security as defined in SP800-57.
 * @param rsa_modulus_bits Size of RSA modulus in bits
 * @return Number of security bits or 0 when unknown.
 */
int rsaModulusSizeToStrengthBits(DWORD rsa_modulus_bits) {
    int security_bits = 0;
    if (rsa_modulus_bits > 1024) { security_bits = 80; }
    if (rsa_modulus_bits > 2048) { security_bits = 112; }
    if (rsa_modulus_bits > 3072) { security_bits = 128; }
    if (rsa_modulus_bits > 7680) { security_bits = 192; }
    if (rsa_modulus_bits > 15360) { security_bits = 256; }
    return security_bits;
}

/**
 * Allocates a new buffer and copies the original one into it in reverse byte by byte.
 *
 * @param buffer Input buffer to be copied in reverse
 * @param buffer_size Size of the buffer to be copied, will also be the size of the newly allocated reverse buffer
 * @return Pointer to newly allocated reverse buffer or NULL on error
 */
unsigned char *duplicate_buffer_in_reverse(const unsigned char *buffer, const ULONG buffer_size) {
    unsigned char *reverse_buffer = malloc(buffer_size);
    if (reverse_buffer == NULL) { return NULL; }
    for (int i = 0; i < buffer_size; i++) {
        reverse_buffer[i] = *(buffer + buffer_size - i - 1);
    }
    return reverse_buffer;
}

/**
 * Allocates a new char buffer in which will the name of the given key be stored.
 *
 * @param key Key whose name is sought
 * @return Pointer to a string buffer with keys name or NULL on error
 */
wchar_t *get_key_name(T_CNG_KEYMGMT_KEYDATA *key) {
    DWORD size;
    SECURITY_STATUS ss = NCryptGetProperty(key->windows_key_handle, NCRYPT_NAME_PROPERTY, NULL, 0, &size, 0);
    if (ss == ERROR_SUCCESS) {
        unsigned char *name = malloc(size);
        if (name == NULL) { return NULL; }
        NCryptGetProperty(key->windows_key_handle, NCRYPT_NAME_PROPERTY, name, size, &size, 0);
        return (wchar_t *) name;
    }
    return NULL;
}

/**
 * The OpenSSL name of the curve of a CNG public key blob
 *
 * The system imports an EC key from a PFX file without a provider hint as an ECDH key, which signs as well.
 *
 * @param magic Magic number in the header of the blob
 * @return The name of the curve (a constant string), NULL for a curve that this provider does not support
 */
static const char *ec_curve_name_from_magic(ULONG magic) {
    switch (magic) {
        case BCRYPT_ECDSA_PUBLIC_P256_MAGIC:
        case BCRYPT_ECDH_PUBLIC_P256_MAGIC:
            return "prime256v1";
        case BCRYPT_ECDSA_PUBLIC_P384_MAGIC:
        case BCRYPT_ECDH_PUBLIC_P384_MAGIC:
            return "secp384r1";
        case BCRYPT_ECDSA_PUBLIC_P521_MAGIC:
        case BCRYPT_ECDH_PUBLIC_P521_MAGIC:
            return "secp521r1";
        default:
            return NULL;
    }
}

/**
 * Whether an EC key is on one of the curves that this provider supports (P-256, P-384, P-521)
 *
 * @param key The key handle
 * @return One if supported, zero otherwise
 */
static int ec_curve_is_supported(NCRYPT_KEY_HANDLE key) {
    DWORD size;
    if (NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, NULL, 0, &size, 0) != ERROR_SUCCESS) { return 0; }
    PBYTE blob = malloc(size);
    if (blob == NULL) { return 0; }
    DWORD received_size;
    int supported = 0;
    if (NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, blob, size, &received_size, 0) == ERROR_SUCCESS
        && received_size >= sizeof(BCRYPT_ECCKEY_BLOB)) {
        supported = ec_curve_name_from_magic(((BCRYPT_ECCKEY_BLOB *) blob)->dwMagic) != NULL;
    }
    free(blob);
    return supported;
}

/**
 * Whether the usage of a key allows signing
 *
 * @param key The key handle
 * @return One if it does, zero if it does not or cannot be read
 */
static int key_may_sign(NCRYPT_KEY_HANDLE key) {
    DWORD usage, size;
    if (NCryptGetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE) &usage, sizeof(usage), &size, 0) != ERROR_SUCCESS) {
        return 0;
    }
    return (usage & NCRYPT_ALLOW_SIGNING_FLAG) != 0;
}

/**
 * Translate the algorithm group of a CNG key into the kind of key
 *
 * @param key The key handle
 * @return The kind of key, CNG_KEY_TYPE_UNKNOWN on error or for a key (or EC curve) that is not supported
 */
T_CNG_KEY_TYPE cng_key_type_from_handle(NCRYPT_KEY_HANDLE key) {
    DWORD size;
    T_CNG_KEY_TYPE type = CNG_KEY_TYPE_UNKNOWN;
    SECURITY_STATUS ss = NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, NULL, 0, &size, 0);
    if (ss != ERROR_SUCCESS) { return type; }
    wchar_t *group = malloc(size);
    if (group == NULL) { return type; }
    DWORD received_size;
    ss = NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, (PBYTE) group, size, &received_size, 0);
    if (ss == ERROR_SUCCESS) {
        if (!wcscmp(group, NCRYPT_RSA_ALGORITHM_GROUP)) { type = CNG_KEY_TYPE_RSA; }
        else if (!wcscmp(group, NCRYPT_ECDSA_ALGORITHM_GROUP) && ec_curve_is_supported(key)) {
            type = CNG_KEY_TYPE_EC;
        } else if (!wcscmp(group, NCRYPT_ECDH_ALGORITHM_GROUP) && ec_curve_is_supported(key) && key_may_sign(key)) {
            type = CNG_KEY_TYPE_EC;
        }
    }
    free(group);
    return type;
}

/**
 * Read the cryptographic length of a CNG key
 *
 * @param key Provider side key object
 * @param key_length Receives the RSA modulus size or the size of the EC curve, in bits
 * @return One on success, zero on error
 */
int cng_get_key_length(T_CNG_KEYMGMT_KEYDATA *key, DWORD *key_length) {
    DWORD received_bytes;
    SECURITY_STATUS ss = NCryptGetProperty(key->windows_key_handle, NCRYPT_LENGTH_PROPERTY, (PBYTE) key_length,
                                           sizeof(*key_length), &received_bytes, 0);
    return ss == ERROR_SUCCESS && received_bytes == sizeof(*key_length);
}

/**
 * Create new provider side key object to be used with other KEYMGMT and SIGNATURE functions
 *
 * @param provctx Provider context, unused
 * @return New provider side key object or NULL on failure
 */
void *cng_keymgmt_new(void *provctx) {
    debug_printf("KEYMGMT> cng_keymgmt_new\n", DEBUG_TRACE, DEBUG_LEVEL);
    T_CNG_KEYMGMT_KEYDATA *keydata = malloc(sizeof(T_CNG_KEYMGMT_KEYDATA));
    if (keydata == NULL) { return NULL; }
    keydata->windows_key_handle = 0;
    keydata->key_type = CNG_KEY_TYPE_UNKNOWN;
    return keydata;
}

/**
 * Duplicate the provider side key object
 *
 * [1] https://www.openssl.org/docs/manmaster/man7/provider-keymgmt.html
 * @param keydata_from Old provider side key object
 * @param selection Selection bit as in [1]
 * @return New provider side key object or NULL on failure
 */
void *cng_keymgmt_dup(const void *keydata_from, int selection) {
    debug_printf("KEYMGMT> cng_keymgmt_dup\n", DEBUG_TRACE, DEBUG_LEVEL);
    const T_CNG_KEYMGMT_KEYDATA *old_keydata = keydata_from;
    T_CNG_KEYMGMT_KEYDATA *new_keydata = cng_keymgmt_new(NULL); /* We do not use provider context in keys */
    if (new_keydata == NULL) { return NULL; }
    if (!duplicate_key_handle(&old_keydata->windows_key_handle, &new_keydata->windows_key_handle)) {
        free(new_keydata);
        return NULL;
    }
    new_keydata->key_type = old_keydata->key_type;
    return new_keydata;
}

/**
 * Free provider side key object
 * @param vkeydata Provider side key object to be deleted
 */
void cng_keymgmt_free(void *vkeydata) {
    debug_printf("KEYMGMT> cng_keymgmt_free\n", DEBUG_TRACE, DEBUG_LEVEL);
    T_CNG_KEYMGMT_KEYDATA *keydata = vkeydata;
    NCryptFreeObject(keydata->windows_key_handle);
    free(keydata);
}

/**
 * Construct a provider side key object based on an object (reference) received from a function compatible with this
 * provider. Usually received from OSSL_PARAM array passed from a store_load() function in STOREMGMT module of provider.
 *
 * @param reference An abstraction that only this provider knows how to interpret. For us, T_CNG_KEYMGMT_KEYDATA
 * @param reference_sz Size of the given reference
 * @return Provider side key object
 */
void *cng_keymgmt_load(const void *reference, size_t reference_sz) {
    debug_printf("KEYMGMT> cng_keymgmt_load\n", DEBUG_TRACE, DEBUG_LEVEL);
    const T_CNG_KEYMGMT_KEYDATA *key = reference;

    //Here we load (from store) our secret key based on the reference of size reference_sz. This is purely provider side thing
    return cng_keymgmt_dup(key, OSSL_KEYMGMT_SELECT_ALL);
}

/**
 * Returns parameter data about given key
 *
 * like the number of security bits. These are listed
 * in https://www.openssl.org/docs/manmaster/man7/provider-keymgmt.html#Common-Information-Parameters
 * @param keydata Provider side key object
 * @param params Requested parameters
 * @return One on success, zero on error
 */
int cng_keymgmt_get_params(void *keydata, OSSL_PARAM params[]) {
    T_CNG_KEYMGMT_KEYDATA *key = keydata;
    debug_printf("KEYMGMT> cng_keymgmt_get_params\n", DEBUG_TRACE, DEBUG_LEVEL);
//    wchar_t *key_name = get_key_name(key);
//    if (key_name != NULL) {
//        printf("KEYMGMT> Core wants params of %ls\n", key_name);
//        free(key_name);
//    }
    OSSL_PARAM *p;
    DWORD key_length;
    if (!cng_get_key_length(key, &key_length)) { return 0; }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    /* The value should be the cryptographic length of the cryptosystem to which the key belongs, in bits.
     * The definition of cryptographic length is specific to the key cryptosystem. */
    if (p != NULL && !OSSL_PARAM_set_int(p, (int) key_length))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    /* The value should be the number of security bits of the given key. Bits of security is defined in SP800-57. */
    if (p != NULL && !OSSL_PARAM_set_int(p, rsaModulusSizeToStrengthBits(key_length))) { return 0; }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    /* The value should be the maximum size that a caller should allocate to safely store a signature */
    if (p != NULL && !OSSL_PARAM_set_int(p, (int) ((key_length + 7) / 8)))
        return 0;
    return 1;
}

/**
 *  Return parameters we can provide through keymgmt_get_params()
 * @param provctx Provider context
 * @return constant OSSL_PARAM arrray with known parameters
 */
const OSSL_PARAM *cng_keymgmt_gettable_params(void *provctx) {
    debug_printf("KEYMGMT> cng_keymgmt_gettable_params\n", 2, DEBUG_LEVEL);
    return cng_keymgmt_param_types;
}

/**
 * Check if provider side key object has particular key part associated
 * @param keydata Provider side key object
 * @param selection Standard selection of key parts
 * @return Whether or not the key object has that selection
 */
int cng_keymgmt_has(const void *keydata, int selection) {
    debug_printf("KEYMGMT> cng_keymgmt_has key structure", DEBUG_TRACE, DEBUG_LEVEL);
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) { debug_printf(" private key", DEBUG_ALL, DEBUG_LEVEL); }
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) { debug_printf(" public key", DEBUG_ALL, DEBUG_LEVEL); }
    if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) { debug_printf(" domain parameters", DEBUG_ALL, DEBUG_LEVEL); }
    if (selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) { debug_printf(" other parameters", DEBUG_ALL, DEBUG_LEVEL); }
    debug_printf("?\n", DEBUG_ALL, DEBUG_LEVEL);
    /* Our keys always have valid public and private parts, additional information is not meaningful, so we
     * can always return true */
    return 1;
}


/**
 * Export data from key given the selection bits
 *
 * The callback is usually evp_keymgmt_util_try_import - keymgmt_lib.c:164
 * [1] https://www.openssl.org/docs/manmaster/man7/provider-keymgmt.html
 * @param keydata Provider side key object
 * @param selection Selection bits as in [1]
 * @param param_cb Callback function that needs to be called with the data being exported for successful return value
 * @param cbarg Arguments for the callback function
 * @return One on success, zero on error
 */
int cng_keymgmt_export(void *keydata, int selection,
                       OSSL_CALLBACK *param_cb, void *cbarg) {
    debug_printf("KEYMGMT> cng_keymgmt_export\n", DEBUG_TRACE, DEBUG_LEVEL);

    T_CNG_KEYMGMT_KEYDATA *cng_keydata = (T_CNG_KEYMGMT_KEYDATA *) keydata;
    OSSL_PARAM *p = NULL;
    OSSL_PARAM params[3];
    PBYTE public_blob = NULL;
    unsigned char *rsa_public_exp_little_endian = NULL;
    unsigned char *rsa_modulus_little_endian = NULL;
    int ret;

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        debug_printf("KEYMGMT> Somebody wants private key exported\n", DEBUG_ALL, DEBUG_LEVEL);
        /* Tough luck, no private key exporting planned */
        return 0;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        debug_printf("KEYMGMT> Somebody wants public key exported\n", DEBUG_ALL, DEBUG_LEVEL);
        DWORD public_blob_size;
        SECURITY_STATUS ss = NCryptExportKey(cng_keydata->windows_key_handle, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, NULL, 0,
                                             &public_blob_size, 0);
        if (ss != ERROR_SUCCESS) { return 0; }
        DWORD publicBlobExpectedSize = public_blob_size;
        public_blob = malloc(public_blob_size);
        if (public_blob == NULL) { return 0; }
        ss = NCryptExportKey(cng_keydata->windows_key_handle, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, public_blob,
                             publicBlobExpectedSize, &public_blob_size, 0);
        if (ss != ERROR_SUCCESS) {
            free(public_blob);
            return 0;
        }
        BCRYPT_RSAKEY_BLOB *pb = (BCRYPT_RSAKEY_BLOB *) public_blob;

        /* The endianness of CNG is opposite to what OpenSSL uses, reverse it first */
        rsa_public_exp_little_endian = duplicate_buffer_in_reverse(
                public_blob + sizeof(BCRYPT_RSAKEY_BLOB), pb->cbPublicExp);
        if (rsa_public_exp_little_endian == NULL) {
            free(public_blob);
            return 0;
        }
        rsa_modulus_little_endian = duplicate_buffer_in_reverse(
                public_blob + sizeof(BCRYPT_RSAKEY_BLOB) + pb->cbPublicExp, pb->cbModulus);
        if (rsa_modulus_little_endian == NULL) {
            free(public_blob);
            free(rsa_public_exp_little_endian);
            return 0;
        }
        params[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, rsa_public_exp_little_endian,
                                            pb->cbPublicExp);
        params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, rsa_modulus_little_endian,
                                            pb->cbModulus);
        params[2] = OSSL_PARAM_construct_end();
        p = params;
    }

    if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        debug_printf("KEYMGMT>  Somebody wants domain parameters exported\n", DEBUG_ALL, DEBUG_LEVEL);
        if (p == NULL) { return 0; }
    }

    if (selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) {
        debug_printf("KEYMGMT> Somebody wants other parameters exported\n", DEBUG_ALL, DEBUG_LEVEL);
        if (p == NULL) { return 0; }
    }

    ret = param_cb(p, cbarg);
    free(public_blob);
    free(rsa_public_exp_little_endian);
    free(rsa_modulus_little_endian);
    return ret;
}

/**
 * Returns what data can _keymgmt_export() export
 *
 * [1] https://www.openssl.org/docs/manmaster/man7/provider-keymgmt.html
 * @param selection Selection bits as in [1]
 * @return The OSSL_PARAM array with values the _keymgmt_export() can return
 */
const OSSL_PARAM *cng_keymgmt_export_types(int selection) {
    debug_printf("KEYMGMT> cng_keymgmt_export_types\n", DEBUG_TRACE, DEBUG_LEVEL);
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        static const OSSL_PARAM export_param_table[] = {
                OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
                OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
                OSSL_PARAM_END
        };
        return export_param_table;
    } else {
        return NULL;
    }
}

/**
 * Returns what data can _keymgmt_export() export
 *
 * [1] https://www.openssl.org/docs/manmaster/man7/provider-keymgmt.html
 * @param provctx Provider context
 * @param selection Selection bits as in [1]
 * @return The OSSL_PARAM array with values the _keymgmt_export() can return
 */
const OSSL_PARAM *cng_keymgmt_export_types_ex(void *provctx, int selection) {
    debug_printf("KEYMGMT> cng_keymgmt_export_types_ex\n", DEBUG_TRACE, DEBUG_LEVEL);
    return cng_keymgmt_export_types(selection);
}


/**
 * Return bits of security of an EC curve as defined in SP800-57.
 * @param curve_bits Size of the curve in bits
 * @return Number of security bits or 0 when unknown.
 */
static int ecCurveSizeToStrengthBits(DWORD curve_bits) {
    if (curve_bits >= 512) { return 256; }
    if (curve_bits >= 384) { return 192; }
    if (curve_bits >= 256) { return 128; }
    if (curve_bits >= 224) { return 112; }
    return 0;
}

/**
 * The size of the DER encoding of the longest ECDSA signature of a curve
 * @param curve_bits Size of the curve in bits
 * @return Maximum number of bytes of the signature
 */
int cng_ecdsa_max_signature_size(DWORD curve_bits) {
    /* Two INTEGERs of the size of the order, in a SEQUENCE. The sign byte is needed when the top bit is used */
    DWORD integer_content = (curve_bits + 7) / 8 + (curve_bits % 8 == 0 ? 1 : 0);
    DWORD integer_size = 1 + (integer_content < 128 ? 1 : 2) + integer_content;
    DWORD content = 2 * integer_size;
    return (int) (1 + (content < 128 ? 1 : 2) + content);
}

/**
 * Export the public key of an EC key into a buffer in the format of an EC key in OpenSSL
 *
 * @param key Provider side key object
 * @param group_name Receives the name of the curve (a constant string)
 * @param point Receives a newly allocated uncompressed point, to be freed by the caller
 * @param point_size Receives the size of the point
 * @return One on success, zero on error
 */
static int export_ec_public_key(T_CNG_KEYMGMT_KEYDATA *key, const char **group_name, unsigned char **point,
                                size_t *point_size) {
    DWORD blob_size;
    SECURITY_STATUS ss = NCryptExportKey(key->windows_key_handle, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, NULL, 0,
                                         &blob_size, 0);
    if (ss != ERROR_SUCCESS) { return 0; }
    PBYTE blob = malloc(blob_size);
    if (blob == NULL) { return 0; }
    DWORD received_size;
    ss = NCryptExportKey(key->windows_key_handle, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, blob, blob_size, &received_size, 0);
    if (ss != ERROR_SUCCESS || received_size < sizeof(BCRYPT_ECCKEY_BLOB)) {
        free(blob);
        return 0;
    }
    BCRYPT_ECCKEY_BLOB *header = (BCRYPT_ECCKEY_BLOB *) blob;
    if (received_size != sizeof(BCRYPT_ECCKEY_BLOB) + 2 * (size_t) header->cbKey) {
        free(blob);
        return 0;
    }
    *group_name = ec_curve_name_from_magic(header->dwMagic);
    if (*group_name == NULL) {
        /* Other curves, for example the ones that Windows names generic */
        free(blob);
        return 0;
    }
    /* CNG gives X and Y as big-endian numbers of equal length, which is the order of the uncompressed point */
    *point_size = 1 + 2 * (size_t) header->cbKey;
    *point = malloc(*point_size);
    if (*point == NULL) {
        free(blob);
        return 0;
    }
    (*point)[0] = POINT_CONVERSION_UNCOMPRESSED;
    memcpy(*point + 1, blob + sizeof(BCRYPT_ECCKEY_BLOB), 2 * (size_t) header->cbKey);
    free(blob);
    return 1;
}

/** Parameters we can provide through keymgmt_get_params() of an EC key */
static const OSSL_PARAM cng_keymgmt_param_types_ec[] = {
        OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_BITS, OSSL_PARAM_INTEGER, NULL, 0),
        OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_SECURITY_BITS, OSSL_PARAM_INTEGER, NULL, 0),
        OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_MAX_SIZE, OSSL_PARAM_INTEGER, NULL, 0),
        OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_GROUP_NAME, OSSL_PARAM_UTF8_STRING, NULL, 0),
        OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0),
        OSSL_PARAM_END
};

/**
 * Returns parameter data about given EC key, see cng_keymgmt_get_params()
 *
 * @param keydata Provider side key object
 * @param params Requested parameters
 * @return One on success, zero on error
 */
int cng_keymgmt_get_params_ec(void *keydata, OSSL_PARAM params[]) {
    T_CNG_KEYMGMT_KEYDATA *key = keydata;
    debug_printf("KEYMGMT> cng_keymgmt_get_params_ec\n", DEBUG_TRACE, DEBUG_LEVEL);
    OSSL_PARAM *p;
    DWORD key_length;
    if (!cng_get_key_length(key, &key_length)) { return 0; }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, (int) key_length)) { return 0; }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, ecCurveSizeToStrengthBits(key_length))) { return 0; }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p != NULL && !OSSL_PARAM_set_int(p, cng_ecdsa_max_signature_size(key_length))) { return 0; }

    OSSL_PARAM *group = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME);
    OSSL_PARAM *encoded = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (group != NULL || encoded != NULL) {
        const char *group_name;
        unsigned char *point;
        size_t point_size;
        if (!export_ec_public_key(key, &group_name, &point, &point_size)) { return 0; }
        int ok = (group == NULL || OSSL_PARAM_set_utf8_string(group, group_name))
                 && (encoded == NULL || OSSL_PARAM_set_octet_string(encoded, point, point_size));
        free(point);
        if (!ok) { return 0; }
    }
    return 1;
}

/**
 * Return parameters we can provide through keymgmt_get_params() of an EC key
 * @param provctx Provider context
 * @return constant OSSL_PARAM array with known parameters
 */
const OSSL_PARAM *cng_keymgmt_gettable_params_ec(void *provctx) {
    debug_printf("KEYMGMT> cng_keymgmt_gettable_params_ec\n", 2, DEBUG_LEVEL);
    return cng_keymgmt_param_types_ec;
}

/**
 * Export data from an EC key given the selection bits, see cng_keymgmt_export()
 *
 * @param keydata Provider side key object
 * @param selection Selection bits
 * @param param_cb Callback function that needs to be called with the data being exported for successful return value
 * @param cbarg Arguments for the callback function
 * @return One on success, zero on error
 */
int cng_keymgmt_export_ec(void *keydata, int selection, OSSL_CALLBACK *param_cb, void *cbarg) {
    debug_printf("KEYMGMT> cng_keymgmt_export_ec\n", DEBUG_TRACE, DEBUG_LEVEL);
    T_CNG_KEYMGMT_KEYDATA *key = keydata;
    OSSL_PARAM params[3];
    int count = 0;

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        /* Tough luck, no private key exporting planned */
        return 0;
    }
    if (!(selection & (OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS))) { return 0; }

    const char *group_name;
    unsigned char *point;
    size_t point_size;
    if (!export_ec_public_key(key, &group_name, &point, &point_size)) { return 0; }
    params[count++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *) group_name, 0);
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        params[count++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, point_size);
    }
    params[count] = OSSL_PARAM_construct_end();
    int ret = param_cb(params, cbarg);
    free(point);
    return ret;
}

/**
 * Returns what data cng_keymgmt_export_ec() can export, see cng_keymgmt_export_types()
 *
 * @param selection Selection bits
 * @return The OSSL_PARAM array with values the export function can return
 */
const OSSL_PARAM *cng_keymgmt_export_types_ec(int selection) {
    debug_printf("KEYMGMT> cng_keymgmt_export_types_ec\n", DEBUG_TRACE, DEBUG_LEVEL);
    static const OSSL_PARAM public_key_table[] = {
            OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
            OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
            OSSL_PARAM_END
    };
    static const OSSL_PARAM domain_table[] = {
            OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
            OSSL_PARAM_END
    };
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return public_key_table;
    } else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        return domain_table;
    }
    return NULL;
}

/**
 * Returns what data cng_keymgmt_export_ec() can export, see cng_keymgmt_export_types_ex()
 *
 * @param provctx Provider context
 * @param selection Selection bits
 * @return The OSSL_PARAM array with values the export function can return
 */
const OSSL_PARAM *cng_keymgmt_export_types_ex_ec(void *provctx, int selection) {
    debug_printf("KEYMGMT> cng_keymgmt_export_types_ex_ec\n", DEBUG_TRACE, DEBUG_LEVEL);
    return cng_keymgmt_export_types_ec(selection);
}

/**
 * Tell the name that the operations on EC keys have in OpenSSL, where it differs from the name of the keys
 *
 * @param operation_id The operation as in provider-keymgmt
 * @return "ECDSA" for signatures, NULL for the operations this provider does not offer
 */
const char *cng_keymgmt_query_operation_name_ec(int operation_id) {
    debug_printf("KEYMGMT> cng_keymgmt_query_operation_name_ec\n", DEBUG_TRACE, DEBUG_LEVEL);
    return operation_id == OSSL_OP_SIGNATURE ? "ECDSA" : NULL;
}

/* OSSL_DISPATCH array of provider functions callable from OpenSSL libraries */
const OSSL_DISPATCH cng_keymgmt_functions[] = {
        {OSSL_FUNC_KEYMGMT_NEW,             (void (*)(void)) cng_keymgmt_new},
        {OSSL_FUNC_KEYMGMT_DUP,             (void (*)(void)) cng_keymgmt_dup},
        {OSSL_FUNC_KEYMGMT_FREE,            (void (*)(void)) cng_keymgmt_free},
        {OSSL_FUNC_KEYMGMT_LOAD,            (void (*)(void)) cng_keymgmt_load},
        {OSSL_FUNC_KEYMGMT_GET_PARAMS,      (void (*)(void)) cng_keymgmt_get_params},
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void)) cng_keymgmt_gettable_params},
        {OSSL_FUNC_KEYMGMT_HAS,             (void (*)(void)) cng_keymgmt_has},
        {OSSL_FUNC_KEYMGMT_EXPORT,          (void (*)(void)) cng_keymgmt_export},
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,    (void (*)(void)) cng_keymgmt_export_types},
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES_EX,    (void (*)(void)) cng_keymgmt_export_types_ex},
        {0, NULL}
};

/* OSSL_DISPATCH array of the provider functions for EC keys */
const OSSL_DISPATCH cng_keymgmt_ec_functions[] = {
        {OSSL_FUNC_KEYMGMT_NEW,             (void (*)(void)) cng_keymgmt_new},
        {OSSL_FUNC_KEYMGMT_DUP,             (void (*)(void)) cng_keymgmt_dup},
        {OSSL_FUNC_KEYMGMT_FREE,            (void (*)(void)) cng_keymgmt_free},
        {OSSL_FUNC_KEYMGMT_LOAD,            (void (*)(void)) cng_keymgmt_load},
        {OSSL_FUNC_KEYMGMT_GET_PARAMS,      (void (*)(void)) cng_keymgmt_get_params_ec},
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void)) cng_keymgmt_gettable_params_ec},
        {OSSL_FUNC_KEYMGMT_HAS,             (void (*)(void)) cng_keymgmt_has},
        {OSSL_FUNC_KEYMGMT_EXPORT,          (void (*)(void)) cng_keymgmt_export_ec},
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,    (void (*)(void)) cng_keymgmt_export_types_ec},
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES_EX, (void (*)(void)) cng_keymgmt_export_types_ex_ec},
        {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void)) cng_keymgmt_query_operation_name_ec},
        {0, NULL}
};
