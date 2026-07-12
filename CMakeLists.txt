cmake_minimum_required(VERSION 3.20)

project(linux-filter VERSION 0.1.0 LANGUAGES C CXX)

include(GNUInstallDirs)
include(CTest)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf>=0.8)
pkg_check_modules(HTTPLIB REQUIRED IMPORTED_TARGET cpp-httplib)
pkg_check_modules(MAXMINDDB REQUIRED IMPORTED_TARGET libmaxminddb>=1.4)
pkg_check_modules(LIBCURL REQUIRED IMPORTED_TARGET libcurl>=7.74)

find_program(CLANG_EXECUTABLE NAMES clang REQUIRED)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    set(BPF_TARGET_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(BPF_TARGET_ARCH arm64)
else()
    message(FATAL_ERROR "Unsupported BPF target architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

set(MULTIARCH_TRIPLET "${CMAKE_LIBRARY_ARCHITECTURE}")
if(NOT MULTIARCH_TRIPLET)
    find_program(DPKG_ARCHITECTURE_EXECUTABLE NAMES dpkg-architecture)
    if(DPKG_ARCHITECTURE_EXECUTABLE)
        execute_process(
            COMMAND ${DPKG_ARCHITECTURE_EXECUTABLE} -qDEB_HOST_MULTIARCH
            OUTPUT_VARIABLE MULTIARCH_TRIPLET
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
    endif()
endif()
if(NOT MULTIARCH_TRIPLET)
    execute_process(
        COMMAND ${CMAKE_C_COMPILER} -dumpmachine
        OUTPUT_VARIABLE MULTIARCH_TRIPLET
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
    )
endif()

set(BPF_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/filter_xdp.bpf.o)
set(BPF_INCLUDE_ARGS -I${CMAKE_CURRENT_SOURCE_DIR}/include)
if(MULTIARCH_TRIPLET AND IS_DIRECTORY "/usr/include/${MULTIARCH_TRIPLET}")
    list(APPEND BPF_INCLUDE_ARGS -I/usr/include/${MULTIARCH_TRIPLET})
endif()

add_custom_command(
    OUTPUT ${BPF_OBJECT}
    COMMAND ${CLANG_EXECUTABLE}
        -O2 -g -target bpf
        -D__TARGET_ARCH_${BPF_TARGET_ARCH}
        -Wall -Werror
        ${BPF_INCLUDE_ARGS}
        -c ${CMAKE_CURRENT_SOURCE_DIR}/bpf/filter_xdp.bpf.c
        -o ${BPF_OBJECT}
    DEPENDS
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/filter_xdp.bpf.c
        ${CMAKE_CURRENT_SOURCE_DIR}/include/filter_shared.h
    VERBATIM
    COMMENT "Compiling XDP/eBPF data plane"
)

add_custom_target(filter-bpf ALL DEPENDS ${BPF_OBJECT})

add_executable(linux-filterd
    src/main.cpp
    src/bpf_manager.cpp
    src/cidr.cpp
    src/config.cpp
    src/a2s_protocol.cpp
    src/query_prober.cpp
    src/geoip_database.cpp
)
add_dependencies(linux-filterd filter-bpf)
target_include_directories(linux-filterd PRIVATE include src)
target_compile_options(linux-filterd PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_compile_definitions(linux-filterd PRIVATE
    FILTER_DEFAULT_CONFIG="${CMAKE_INSTALL_FULL_SYSCONFDIR}/linux-filter/config.json"
    FILTER_DEFAULT_BPF_OBJECT="${CMAKE_INSTALL_FULL_LIBDIR}/linux-filter/filter_xdp.bpf.o"
    FILTER_DEFAULT_WEB_DIR="${CMAKE_INSTALL_FULL_DATADIR}/linux-filter/web"
)
target_link_libraries(linux-filterd PRIVATE
    PkgConfig::LIBBPF
    PkgConfig::HTTPLIB
    nlohmann_json::nlohmann_json
    Threads::Threads
    PkgConfig::MAXMINDDB
    PkgConfig::LIBCURL
)

if(BUILD_TESTING)
    add_executable(filter-config-tests
        tests/config_tests.cpp
        src/cidr.cpp
        src/config.cpp
        src/geoip_database.cpp
    )
    target_include_directories(filter-config-tests PRIVATE include src)
    target_compile_options(filter-config-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(filter-config-tests PRIVATE nlohmann_json::nlohmann_json
        PkgConfig::MAXMINDDB PkgConfig::LIBCURL)
    add_test(NAME filter-config-tests COMMAND filter-config-tests)

    add_executable(filter-a2s-protocol-tests
        tests/a2s_protocol_tests.cpp
        src/a2s_protocol.cpp
    )
    target_include_directories(filter-a2s-protocol-tests PRIVATE src)
    target_compile_options(filter-a2s-protocol-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME filter-a2s-protocol-tests COMMAND filter-a2s-protocol-tests)

    add_executable(filter-query-prober-tests
        tests/query_prober_tests.cpp
        src/query_prober.cpp
        src/a2s_protocol.cpp
    )
    target_include_directories(filter-query-prober-tests PRIVATE include src)
    target_compile_options(filter-query-prober-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(filter-query-prober-tests PRIVATE
        nlohmann_json::nlohmann_json Threads::Threads)
    add_test(NAME filter-query-prober-tests COMMAND filter-query-prober-tests)

    add_executable(filter-xdp-tests tests/xdp_tests.cpp)
    add_dependencies(filter-xdp-tests filter-bpf)
    target_include_directories(filter-xdp-tests PRIVATE include)
    target_compile_options(filter-xdp-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # LIBBPF_OPTS is a C-compatible libbpf macro that intentionally uses a
        # GNU statement expression and C99 compound literal in C++ tests.
        target_compile_options(filter-xdp-tests PRIVATE
            -Wno-gnu-statement-expression-from-macro-expansion
            -Wno-c99-extensions
            -Wno-missing-designated-field-initializers)
    endif()
    target_compile_definitions(filter-xdp-tests PRIVATE FILTER_TEST_BPF_OBJECT="${BPF_OBJECT}")
    target_link_libraries(filter-xdp-tests PRIVATE PkgConfig::LIBBPF)
    add_test(NAME filter-xdp-tests COMMAND filter-xdp-tests)
    set_tests_properties(filter-xdp-tests PROPERTIES SKIP_RETURN_CODE 77)

    add_test(NAME filter-forwarding-integration
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/forwarding_integration.sh
                     ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(filter-forwarding-integration PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 45)
endif()

configure_file(
    packaging/linux-filter.service.in
    ${CMAKE_CURRENT_BINARY_DIR}/linux-filter.service
    @ONLY
)
configure_file(
    scripts/uninstall.sh.in
    ${CMAKE_CURRENT_BINARY_DIR}/uninstall.sh
    @ONLY
)

install(TARGETS linux-filterd RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
install(FILES ${BPF_OBJECT} DESTINATION ${CMAKE_INSTALL_LIBDIR}/linux-filter)
install(DIRECTORY web/ DESTINATION ${CMAKE_INSTALL_DATADIR}/linux-filter/web)
install(FILES config/config.json DESTINATION ${CMAKE_INSTALL_DATADIR}/linux-filter/examples)
install(FILES README.md README.en.md DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/linux-filter.service
        DESTINATION lib/systemd/system)
install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/uninstall.sh
        DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/linux-filter)
