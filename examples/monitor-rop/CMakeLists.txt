set(eapp_bin   monitor-eapp)
set(host_bin   monitor-runner)
set(verify_bin monitor-verify)
set(vendor_bin vendor-cert)
set(self_test_bin monitor-cfg-test)
set(eapp_src   eapp/main.c)
set(host_src   host/runner.cpp host/monitor_host.cpp)
set(verify_src verifier/verify.cpp verifier/cfg_check.cpp)
set(vendor_src verifier/vendor_cert.cpp verifier/cfg_check.cpp)
set(package_name "monitor-rop.ke")
set(eyrie_plugins "none")

if(NOT DEFINED fw_bin)
  set(fw_bin ../../../images/fw_jump.bin)
endif()
get_filename_component(fw_file ${fw_bin} NAME)

set(package_script
  "./${host_bin} ${eapp_bin} eyrie-rt loader.bin --sm-bin ${fw_file} --out report.json")

# ── Enclave application ───────────────────────────────────────────────

add_executable(${eapp_bin} ${eapp_src})
target_link_libraries(${eapp_bin}
  "-nostdlib -static"
  ${KEYSTONE_LIB_EAPP}
  ${KEYSTONE_LIB_EDGE})
target_include_directories(${eapp_bin}
  PUBLIC ${KEYSTONE_SDK_DIR}/include/app
  PUBLIC ${KEYSTONE_SDK_DIR}/include/edge
  PUBLIC ${KEYSTONE_SDK_DIR}/include)

# ── Host runner ───────────────────────────────────────────────────────

add_executable(${host_bin} ${host_src})
target_link_libraries(${host_bin}
  ${KEYSTONE_LIB_HOST}
  ${KEYSTONE_LIB_EDGE}
  ${KEYSTONE_LIB_VERIFIER})
set_target_properties(${host_bin}
  PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(${host_bin}
  PUBLIC ${KEYSTONE_SDK_DIR}/include
  PUBLIC ${KEYSTONE_SDK_DIR}/include/host
  PUBLIC ${KEYSTONE_SDK_DIR}/include/edge
  PUBLIC ${KEYSTONE_SDK_DIR}/include/verifier
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/host)

# ── Third-party standalone verifier ──────────────────────────────────

add_executable(${verify_bin} ${verify_src})
target_link_libraries(${verify_bin}
  ${KEYSTONE_LIB_VERIFIER})
set_target_properties(${verify_bin}
  PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(${verify_bin}
  PUBLIC ${KEYSTONE_SDK_DIR}/include
  PUBLIC ${KEYSTONE_SDK_DIR}/include/verifier)

# ── Vendor-signed certificate tool (Create/Verify/ReMeasurement) ─────

add_executable(${vendor_bin} ${vendor_src})
target_link_libraries(${vendor_bin}
  ${KEYSTONE_LIB_VERIFIER})
set_target_properties(${vendor_bin}
  PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(${vendor_bin}
  PUBLIC ${KEYSTONE_SDK_DIR}/include
  PUBLIC ${KEYSTONE_SDK_DIR}/include/verifier
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/verifier)

# ── CFG checker self-test (Phase 6) ──────────────────────────────────

add_executable(${self_test_bin}
  verifier/cfg_self_test.cpp verifier/cfg_check.cpp)
target_link_libraries(${self_test_bin}
  ${KEYSTONE_LIB_VERIFIER})
set_target_properties(${self_test_bin}
  PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(${self_test_bin}
  PUBLIC ${KEYSTONE_SDK_DIR}/include
  PUBLIC ${KEYSTONE_SDK_DIR}/include/verifier
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/verifier)

# ── Eyrie runtime ─────────────────────────────────────────────────────

set(eyrie_files_to_copy .options_log eyrie-rt loader.bin)
add_eyrie_runtime(${eapp_bin}-eyrie
  ${eyrie_plugins}
  ${eyrie_files_to_copy})

# ── Package ───────────────────────────────────────────────────────────

add_keystone_package(${eapp_bin}-package
  ${package_name}
  "${package_script}"
  ${eyrie_files_to_copy} ${eapp_bin} ${host_bin} ${verify_bin}
  ${vendor_bin} ${self_test_bin} ${fw_bin})

add_dependencies(${eapp_bin}-package ${eapp_bin}-eyrie)
add_dependencies(examples ${eapp_bin}-package)
