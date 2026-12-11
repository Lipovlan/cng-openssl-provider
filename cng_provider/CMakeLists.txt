add_library(cng_provider MODULE cng_provider.c
        store/cng_store_functions.c
        keymgmt/cng_keymgmt_functions.c
        signature/cng_signature_functions.c
        ../debug.c)

# The OpenSSL headers export the entry point only when OpenSSL was built as DLLs
if(MSVC)
  target_sources(cng_provider PRIVATE cng_provider.def)
endif()
target_include_directories(cng_provider PRIVATE ${OPENSSL_INCLUDE_DIR})
target_link_libraries(cng_provider PRIVATE OpenSSL::Crypto ncrypt crypt32 bcrypt)

install(TARGETS cng_provider DESTINATION lib/ossl-modules)
