add_executable(cng_provider_test test_main.c test_win.c)
target_link_libraries(cng_provider_test PRIVATE OpenSSL::SSL OpenSSL::Crypto ncrypt crypt32)
add_dependencies(cng_provider_test cng_provider)

# The provider is loaded from the folder it was built in
add_test(NAME cng_provider COMMAND cng_provider_test)
set_tests_properties(cng_provider PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=$<TARGET_FILE_DIR:cng_provider>"
        FAIL_REGULAR_EXPRESSION "FAIL ")
