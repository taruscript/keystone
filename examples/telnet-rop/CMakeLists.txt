set(eapp_bin   telnet-eapp)
set(host_bin   telnet-runner)
set(eapp_src   eapp/main.c)
set(host_src   host/main.cpp)
set(package_name "telnet-rop.ke")
set(eyrie_plugins "none")

if(NOT DEFINED fw_bin)
  set(fw_bin ../../../images/fw_jump.bin)
endif()
get_filename_component(fw_file ${fw_bin} NAME)

set(package_script
  "./${host_bin} ${eapp_bin} eyrie-rt loader.bin --port 7777")

# ── Enclave application ───────────────────────────────────────────────

add_executable(${eapp_bin} ${eapp_src})
target_compile_options(${eapp_bin} PRIVATE
  -fno-stack-protector
  -msmall-data-limit=0
  -mno-relax)
target_link_options(${eapp_bin} PRIVATE
  -Wl,--no-relax)
target_link_libraries(${eapp_bin}
  "-nostdlib -static"
  ${KEYSTONE_LIB_EAPP}
  ${KEYSTONE_LIB_EDGE})
target_include_directories(${eapp_bin}
  PUBLIC ${KEYSTONE_SDK_DIR}/include/app
  PUBLIC ${KEYSTONE_SDK_DIR}/include/edge
  PUBLIC ${KEYSTONE_SDK_DIR}/include)   # for shared/rop_policy.h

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
  PUBLIC ${KEYSTONE_SDK_DIR}/include/verifier)

# ── Eyrie runtime ─────────────────────────────────────────────────────

set(eyrie_files_to_copy .options_log eyrie-rt loader.bin)
add_eyrie_runtime(${eapp_bin}-eyrie
  ${eyrie_plugins}
  ${eyrie_files_to_copy})

# ── Package ───────────────────────────────────────────────────────────

add_keystone_package(${eapp_bin}-package
  ${package_name}
  "${package_script}"
  ${eyrie_files_to_copy} ${eapp_bin} ${host_bin} ${fw_bin})

add_dependencies(${eapp_bin}-package ${eapp_bin}-eyrie)
add_dependencies(examples ${eapp_bin}-package)
