#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_win.h"

struct cng_test_identity {
    WCHAR key_name[80];
    WCHAR provider_name[80];
    /* Zero for a CNG key storage provider, else the type of the legacy CSP that holds the key */
    DWORD provider_type;
    int machine;
    DWORD location;
    unsigned char fingerprint[CNG_TEST_FINGERPRINT_SIZE];
    PCCERT_CONTEXT cert;
    int key_deleted;
};

static const struct {
    LPCWSTR algorithm;
    DWORD rsa_bits;
    LPCWSTR curve;
    LPCSTR signature_oid;
    /* Usage of the key that replaces the one that signed the certificate, zero for none */
    DWORD usage_after_signing;
} kinds[] = {
    {BCRYPT_RSA_ALGORITHM, 2048, NULL, szOID_RSA_SHA256RSA},
    {BCRYPT_RSA_ALGORITHM, 3072, NULL, szOID_RSA_SHA256RSA},
    {BCRYPT_ECDSA_P256_ALGORITHM, 0, NULL, szOID_ECDSA_SHA256},
    {BCRYPT_ECDSA_P384_ALGORITHM, 0, NULL, szOID_ECDSA_SHA384},
    {BCRYPT_ECDSA_P521_ALGORITHM, 0, NULL, szOID_ECDSA_SHA512},
    {BCRYPT_ECDSA_ALGORITHM, 0, L"nistP256", szOID_ECDSA_SHA256},
    {BCRYPT_ECDSA_ALGORITHM, 0, L"nistP384", szOID_ECDSA_SHA384},
    {BCRYPT_ECDSA_ALGORITHM, 0, L"nistP521", szOID_ECDSA_SHA512},
    {BCRYPT_ECDSA_ALGORITHM, 0, L"secP256k1", szOID_ECDSA_SHA256},
    {BCRYPT_ECDH_P256_ALGORITHM, 0, NULL, szOID_ECDSA_SHA256, NCRYPT_ALLOW_KEY_AGREEMENT_FLAG},
};

/* The password of every PFX that the tests use */
#define PFX_PASSWORD L"test"

static HCERTSTORE open_my_store(DWORD location) {
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, location, L"MY");
}

static int open_key(const cng_test_identity *identity, NCRYPT_PROV_HANDLE *provider, NCRYPT_KEY_HANDLE *key) {
    if (identity->provider_type != 0) { return 0; }
    if (NCryptOpenStorageProvider(provider, identity->provider_name, 0) != ERROR_SUCCESS) { return 0; }
    DWORD flags = identity->machine ? NCRYPT_MACHINE_KEY_FLAG : 0;
    if (NCryptOpenKey(*provider, key, identity->key_name, 0, flags) != ERROR_SUCCESS) {
        NCryptFreeObject(*provider);
        return 0;
    }
    return 1;
}

static cng_test_identity *identity_create(enum cng_test_key_type type, int machine, int exportable) {
    static LONG counter = 0;
    cng_test_identity *identity = calloc(1, sizeof(*identity));
    if (identity == NULL) { return NULL; }
    wcscpy_s(identity->provider_name, 80, MS_KEY_STORAGE_PROVIDER);
    identity->machine = machine;
    identity->location = machine ? CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER;
    swprintf_s(identity->key_name, 80, L"cng-provider-test-%08lx-%08lx-%ld", GetCurrentProcessId(), GetTickCount(),
               InterlockedIncrement(&counter));

    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0;
    HCERTSTORE store = NULL;
    BYTE *name_blob = NULL;
    int ok = 0;

    if (NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) { goto end; }
    DWORD key_flags = (machine ? NCRYPT_MACHINE_KEY_FLAG : 0) | NCRYPT_OVERWRITE_KEY_FLAG;
    if (NCryptCreatePersistedKey(provider, &key, kinds[type].algorithm, identity->key_name, 0, key_flags)
        != ERROR_SUCCESS) { goto end; }
    if (kinds[type].rsa_bits != 0) {
        DWORD bits = kinds[type].rsa_bits;
        if (NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (PBYTE) &bits, sizeof(bits), NCRYPT_PERSIST_FLAG)
            != ERROR_SUCCESS) { goto end; }
    }
    if (kinds[type].curve != NULL) {
        if (NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (PBYTE) kinds[type].curve,
                              (DWORD) ((wcslen(kinds[type].curve) + 1) * sizeof(WCHAR)), 0) != ERROR_SUCCESS) {
            goto end;
        }
    }
    if (exportable) {
        DWORD policy = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
        if (NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE) &policy, sizeof(policy), NCRYPT_PERSIST_FLAG)
            != ERROR_SUCCESS) { goto end; }
    }
    if (NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) { goto end; }

    WCHAR subject[128];
    swprintf_s(subject, 128, L"CN=%ls", identity->key_name);
    DWORD name_size = 0;
    if (!CertStrToNameW(X509_ASN_ENCODING, subject, CERT_X500_NAME_STR, NULL, NULL, &name_size, NULL)) { goto end; }
    name_blob = malloc(name_size);
    if (name_blob == NULL) { goto end; }
    if (!CertStrToNameW(X509_ASN_ENCODING, subject, CERT_X500_NAME_STR, NULL, name_blob, &name_size, NULL)) {
        goto end;
    }
    CERT_NAME_BLOB subject_blob = {name_size, name_blob};

    CRYPT_KEY_PROV_INFO key_info;
    memset(&key_info, 0, sizeof(key_info));
    key_info.pwszContainerName = identity->key_name;
    key_info.pwszProvName = (LPWSTR) MS_KEY_STORAGE_PROVIDER;
    key_info.dwFlags = machine ? NCRYPT_MACHINE_KEY_FLAG : 0;

    CRYPT_ALGORITHM_IDENTIFIER signature_algorithm;
    memset(&signature_algorithm, 0, sizeof(signature_algorithm));
    signature_algorithm.pszObjId = (LPSTR) kinds[type].signature_oid;

    SYSTEMTIME start, end;
    FILETIME ft;
    ULARGE_INTEGER t;
    GetSystemTimeAsFileTime(&ft);
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    t.QuadPart -= 24ULL * 3600ULL * 10000000ULL;
    ft.dwLowDateTime = t.LowPart;
    ft.dwHighDateTime = t.HighPart;
    FileTimeToSystemTime(&ft, &start);
    t.QuadPart += 366ULL * 24ULL * 3600ULL * 10000000ULL;
    ft.dwLowDateTime = t.LowPart;
    ft.dwHighDateTime = t.HighPart;
    FileTimeToSystemTime(&ft, &end);

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(key, &subject_blob, 0, &key_info, &signature_algorithm,
                                                        &start, &end, NULL);
    if (cert == NULL) { goto end; }
    if (kinds[type].usage_after_signing != 0) {
        /* The usage cannot change once the key is final, so a key with that usage replaces the one that signed. The
         * certificate then names a key that is not its own, which is enough to look it up. */
        DWORD usage = kinds[type].usage_after_signing;
        NCryptFreeObject(key);
        key = 0;
        if (NCryptCreatePersistedKey(provider, &key, kinds[type].algorithm, identity->key_name, 0, key_flags)
                != ERROR_SUCCESS
            || NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE) &usage, sizeof(usage), NCRYPT_PERSIST_FLAG)
                != ERROR_SUCCESS
            || NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
            CertFreeCertificateContext(cert);
            goto end;
        }
    }

    store = open_my_store(identity->location);
    if (store == NULL) {
        CertFreeCertificateContext(cert);
        goto end;
    }
    BOOL added = CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_REPLACE_EXISTING, &identity->cert);
    CertFreeCertificateContext(cert);
    if (!added) { goto end; }

    DWORD hash_size = CNG_TEST_FINGERPRINT_SIZE;
    if (!CertGetCertificateContextProperty(identity->cert, CERT_SHA256_HASH_PROP_ID, identity->fingerprint,
                                           &hash_size)) { goto end; }
    ok = 1;

end:
    free(name_blob);
    if (store != NULL) { CertCloseStore(store, 0); }
    if (key != 0) { NCryptFreeObject(key); }
    if (provider != 0) { NCryptFreeObject(provider); }
    if (!ok) {
        cng_test_identity_destroy(identity);
        return NULL;
    }
    return identity;
}

cng_test_identity *cng_test_identity_create(enum cng_test_key_type type, int machine) {
    return identity_create(type, machine, 0);
}

/* Import the PFX and put its certificate in the MY store. The key stays where the import has put it. */
static cng_test_identity *identity_from_pfx(CRYPT_DATA_BLOB *pfx, int machine) {
    cng_test_identity *identity = NULL;
    HCERTSTORE imported = NULL, store = NULL;
    PCCERT_CONTEXT cert = NULL;
    CRYPT_KEY_PROV_INFO *info = NULL;
    int ok = 0;

    imported = PFXImportCertStore(pfx, PFX_PASSWORD, machine ? CRYPT_MACHINE_KEYSET : CRYPT_USER_KEYSET);
    if (imported == NULL) { goto end; }
    cert = CertEnumCertificatesInStore(imported, NULL);
    if (cert == NULL) { goto end; }

    /* The names of the key come first, so that the key is deleted when something below fails */
    DWORD info_size = 0;
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &info_size)) { goto end; }
    info = malloc(info_size);
    if (info == NULL) { goto end; }
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, info, &info_size)) { goto end; }
    identity = calloc(1, sizeof(*identity));
    if (identity == NULL) { goto end; }
    identity->machine = machine;
    identity->location = machine ? CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER;
    wcscpy_s(identity->key_name, 80, info->pwszContainerName);
    wcscpy_s(identity->provider_name, 80, info->pwszProvName);
    identity->provider_type = info->dwProvType;

    store = open_my_store(identity->location);
    if (store == NULL) { goto end; }
    if (!CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_REPLACE_EXISTING, &identity->cert)) { goto end; }
    DWORD hash_size = CNG_TEST_FINGERPRINT_SIZE;
    if (!CertGetCertificateContextProperty(identity->cert, CERT_SHA256_HASH_PROP_ID, identity->fingerprint,
                                           &hash_size)) { goto end; }
    ok = 1;

end:
    free(info);
    if (cert != NULL) { CertFreeCertificateContext(cert); }
    if (imported != NULL) { CertCloseStore(imported, 0); }
    if (store != NULL) { CertCloseStore(store, 0); }
    if (!ok) {
        cng_test_identity_destroy(identity);
        return NULL;
    }
    return identity;
}

cng_test_identity *cng_test_identity_create_from_pfx(enum cng_test_key_type type, int machine) {
    cng_test_identity *source = identity_create(type, machine, 1);
    cng_test_identity *identity = NULL;
    HCERTSTORE memory_store = NULL;
    CRYPT_DATA_BLOB pfx = {0, NULL};

    if (source == NULL) { return NULL; }
    memory_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (memory_store == NULL) { goto end; }
    if (!CertAddCertificateContextToStore(memory_store, source->cert, CERT_STORE_ADD_ALWAYS, NULL)) { goto end; }
    if (!PFXExportCertStoreEx(memory_store, &pfx, PFX_PASSWORD, NULL, EXPORT_PRIVATE_KEYS)) { goto end; }
    pfx.pbData = malloc(pfx.cbData);
    if (pfx.pbData == NULL) { goto end; }
    if (!PFXExportCertStoreEx(memory_store, &pfx, PFX_PASSWORD, NULL, EXPORT_PRIVATE_KEYS)) { goto end; }

    /* The key and the certificate that were made are removed, only the file is left */
    cng_test_identity_destroy(source);
    source = NULL;
    identity = identity_from_pfx(&pfx, machine);

end:
    free(pfx.pbData);
    if (memory_store != NULL) { CertCloseStore(memory_store, 0); }
    cng_test_identity_destroy(source);
    return identity;
}

cng_test_identity *cng_test_identity_import_pfx(const unsigned char *data, unsigned long size, int machine) {
    CRYPT_DATA_BLOB pfx = {size, (BYTE *) data};
    return identity_from_pfx(&pfx, machine);
}

void cng_test_identity_describe(const cng_test_identity *identity, char *text, size_t size) {
    char group[40] = "-";
    NCRYPT_PROV_HANDLE provider;
    NCRYPT_KEY_HANDLE key;
    if (open_key(identity, &provider, &key)) {
        WCHAR wide[40];
        DWORD length = 0;
        if (NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, (PBYTE) wide, sizeof(wide), &length, 0)
            == ERROR_SUCCESS) {
            snprintf(group, sizeof(group), "%ls", wide);
        }
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
    }
    snprintf(text, size, "provider \"%ls\" type %lu, algorithm group %s", identity->provider_name,
             (unsigned long) identity->provider_type, group);
}

const unsigned char *cng_test_identity_fingerprint(const cng_test_identity *identity) {
    return identity->fingerprint;
}

void cng_test_identity_fingerprint_hex(const cng_test_identity *identity, char hex[2 * CNG_TEST_FINGERPRINT_SIZE + 1]) {
    for (int i = 0; i < CNG_TEST_FINGERPRINT_SIZE; ++i) {
        sprintf_s(hex + 2 * i, 3, "%02x", identity->fingerprint[i]);
    }
}

const unsigned char *cng_test_identity_der(const cng_test_identity *identity, unsigned long *length) {
    *length = identity->cert->cbCertEncoded;
    return identity->cert->pbCertEncoded;
}

void cng_test_identity_delete_key(cng_test_identity *identity) {
    NCRYPT_PROV_HANDLE provider;
    NCRYPT_KEY_HANDLE key;
    if (identity->key_deleted) { return; }
    if (identity->provider_type != 0) {
        /* A key of a legacy provider is deleted by deleting its key set */
        HCRYPTPROV csp;
        CryptAcquireContextW(&csp, identity->key_name, identity->provider_name, identity->provider_type,
                             CRYPT_DELETEKEYSET | CRYPT_SILENT | (identity->machine ? CRYPT_MACHINE_KEYSET : 0));
        identity->key_deleted = 1;
        return;
    }
    if (!open_key(identity, &provider, &key)) { return; }
    /* NCryptDeleteKey frees the handle when it succeeds */
    if (NCryptDeleteKey(key, 0) != ERROR_SUCCESS) { NCryptFreeObject(key); }
    NCryptFreeObject(provider);
    identity->key_deleted = 1;
}

void cng_test_identity_destroy(cng_test_identity *identity) {
    if (identity == NULL) { return; }
    if (identity->cert != NULL) {
        HCERTSTORE store = open_my_store(identity->location);
        if (store != NULL) {
            CRYPT_HASH_BLOB hash = {CNG_TEST_FINGERPRINT_SIZE, identity->fingerprint};
            PCCERT_CONTEXT found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA256_HASH,
                                                              &hash, NULL);
            /* The delete function frees the context of the found certificate */
            if (found != NULL) { CertDeleteCertificateFromStore(found); }
            CertCloseStore(store, 0);
        }
        CertFreeCertificateContext(identity->cert);
    }
    cng_test_identity_delete_key(identity);
    free(identity);
}

int cng_test_is_admin(void) {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID group = NULL;
    BOOL member = FALSE;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &group)) {
        if (!CheckTokenMembership(NULL, group, &member)) { member = FALSE; }
        FreeSid(group);
    }
    return member ? 1 : 0;
}

/* The same for a key of a legacy provider: it refuses to export its private part */
static int legacy_key_is_exportable(const cng_test_identity *identity) {
    HCRYPTPROV csp;
    HCRYPTKEY key;
    DWORD size = 0;
    int exportable = -1;
    if (!CryptAcquireContextW(&csp, identity->key_name, identity->provider_name, identity->provider_type,
                              CRYPT_SILENT | (identity->machine ? CRYPT_MACHINE_KEYSET : 0))) { return -1; }
    if (CryptGetUserKey(csp, AT_KEYEXCHANGE, &key) || CryptGetUserKey(csp, AT_SIGNATURE, &key)) {
        exportable = CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, NULL, &size) ? 1 : 0;
        CryptDestroyKey(key);
    }
    CryptReleaseContext(csp, 0);
    return exportable;
}

int cng_test_key_is_exportable(const cng_test_identity *identity) {
    NCRYPT_PROV_HANDLE provider;
    NCRYPT_KEY_HANDLE key;
    DWORD size = 0;
    int exportable = 0;
    if (identity->provider_type != 0) { return legacy_key_is_exportable(identity); }
    if (!open_key(identity, &provider, &key)) { return -1; }
    /* A key that is not exportable refuses every export of its private part */
    if (NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, NULL, 0, &size, 0) == ERROR_SUCCESS) {
        exportable = 1;
    }
    NCryptFreeObject(key);
    NCryptFreeObject(provider);
    return exportable;
}
