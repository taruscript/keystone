project(untrusted-rop C)

set(daemon_bin   vuln-server)
set(daemon_src   vuln/server.c)
set(package_name "untrusted-rop.ke")

# The package script just unpacks the bundle; the user starts the
# daemon by hand so they can paste rop_step / win addresses into
# exploit.py.  See README.md for the full workflow.
set(package_script
  "echo 'untrusted-rop unpacked.  See README.md for usage.'")

add_executable(${daemon_bin} ${daemon_src})
# Demo only -- disable every defence so the stack overflow is reachable.
target_compile_options(${daemon_bin} PRIVATE
  -O0 -fno-stack-protector -no-pie)
target_link_options(${daemon_bin} PRIVATE
  -static -no-pie -fno-stack-protector)

# Phase 7: extract the vendor-side CFG description right after the
# daemon links.  cfg_extract.py shells out to riscv64 objdump.  We let
# the script auto-detect the toolchain on PATH since Buildroot puts
# riscv64-buildroot-linux-gnu-objdump in the per-package host bin dir
# we already inherit.
set(cfg_extract_py
  ${KEYSTONE_SDK_DIR}/tools/cfg_extract/cfg_extract.py)
set(daemon_cfg ${CMAKE_CURRENT_BINARY_DIR}/${daemon_bin}.cfg.json)
add_custom_command(
  TARGET ${daemon_bin} POST_BUILD
  BYPRODUCTS ${daemon_cfg}
  COMMAND python3 ${cfg_extract_py}
          $<TARGET_FILE:${daemon_bin}> ${daemon_cfg}
  COMMENT "Extracting CFG for ${daemon_bin} via cfg_extract.py")

add_keystone_package(${daemon_bin}-package
  ${package_name}
  "${package_script}"
  ${daemon_bin}
  ${daemon_cfg}
  ${CMAKE_CURRENT_SOURCE_DIR}/exploit.py
  ${CMAKE_CURRENT_SOURCE_DIR}/README.md)

add_dependencies(examples ${daemon_bin}-package)
