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

add_keystone_package(${daemon_bin}-package
  ${package_name}
  "${package_script}"
  ${daemon_bin}
  ${CMAKE_CURRENT_SOURCE_DIR}/exploit.py
  ${CMAKE_CURRENT_SOURCE_DIR}/README.md)

add_dependencies(examples ${daemon_bin}-package)
