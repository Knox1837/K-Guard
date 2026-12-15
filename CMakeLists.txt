cmake_minimum_required(VERSION 3.18)
project(kguard C)

# Build (from the project root):
#   cmake -S . -B build
#   cmake --build build
# Result: ./monitor in the project root. Run it with: sudo ./monitor | python3 src/user/graphengine.py
# Needs: clang, bpftool, libbpf-dev, libelf-dev, zlib1g-dev vmlinux.h: uses include/vmlinux.h if present, otherwise generates it from /sys/kernel/btf/vmlinux into the build directory.

set(CMAKE_C_STANDARD 11)

find_program(CLANG_EXE NAMES clang REQUIRED)
find_program(BPFTOOL_EXE NAMES bpftool REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED libbpf)
find_library(ELF_LIB NAMES elf REQUIRED)
find_library(Z_LIB NAMES z REQUIRED)

# Target architecture for the BPF programs (x86 / arm64)
execute_process(COMMAND uname -m OUTPUT_VARIABLE HOST_ARCH OUTPUT_STRIP_TRAILING_WHITESPACE)
if(HOST_ARCH STREQUAL "x86_64")
  set(BPF_ARCH x86)
elseif(HOST_ARCH MATCHES "^(aarch64|arm64)$")
  set(BPF_ARCH arm64)
else()
  message(FATAL_ERROR "Unsupported architecture: ${HOST_ARCH}")
endif()

# Multiarch include dir (e.g. /usr/include/x86_64-linux-gnu) for asm/ headers
execute_process(COMMAND ${CMAKE_C_COMPILER} -print-multiarch
                OUTPUT_VARIABLE MULTIARCH OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
set(MULTIARCH_INC "")
if(MULTIARCH)
  set(MULTIARCH_INC -I/usr/include/${MULTIARCH})
endif()

set(GEN_DIR ${CMAKE_BINARY_DIR}/generated)
file(MAKE_DIRECTORY ${GEN_DIR})

# Sensitive-path keyword table, generated from config/sensitive_paths.yaml (the
# single source of truth shared with the Python user-space checks) so the
# kernel-side monitor's keyword scan never drifts out of sync.
find_program(PYTHON3_EXE NAMES python3 REQUIRED)
set(SENSITIVE_PATHS_YAML ${CMAKE_SOURCE_DIR}/config/sensitive_paths.yaml)
set(SENSITIVE_KEYWORDS_H ${GEN_DIR}/sensitive_keywords_generated.h)
add_custom_command(
  OUTPUT ${SENSITIVE_KEYWORDS_H}
  COMMAND ${PYTHON3_EXE} ${CMAKE_SOURCE_DIR}/script/gen_sensitive_keywords_header.py ${SENSITIVE_KEYWORDS_H}
  DEPENDS ${CMAKE_SOURCE_DIR}/script/gen_sensitive_keywords_header.py
          ${CMAKE_SOURCE_DIR}/src/user/sensitive_paths.py
          ${SENSITIVE_PATHS_YAML}
  VERBATIM)
add_custom_target(sensitive_keywords_header DEPENDS ${SENSITIVE_KEYWORDS_H})

# vmlinux.h
if(EXISTS ${CMAKE_SOURCE_DIR}/include/vmlinux.h)
  set(VMLINUX_DIR ${CMAKE_SOURCE_DIR}/include)
  set(VMLINUX_DEP ${CMAKE_SOURCE_DIR}/include/vmlinux.h)
else()
  set(VMLINUX_DIR ${GEN_DIR})
  set(VMLINUX_DEP ${GEN_DIR}/vmlinux.h)
  add_custom_command(
    OUTPUT ${GEN_DIR}/vmlinux.h
    COMMAND sh -c "\"$0\" btf dump file /sys/kernel/btf/vmlinux format c > \"$1\""
            ${BPFTOOL_EXE} ${GEN_DIR}/vmlinux.h
    VERBATIM)
endif()

# 1. eBPF object
set(BPF_SRC ${CMAKE_SOURCE_DIR}/src/kernel/kguard.bpf.c)
set(BPF_OBJ ${GEN_DIR}/kguard.bpf.o)
add_custom_command(
  OUTPUT ${BPF_OBJ}
  COMMAND ${CLANG_EXE} -g -O2 -target bpf -D__TARGET_ARCH_${BPF_ARCH}
          -Wno-missing-declarations
          -I${VMLINUX_DIR} -I${CMAKE_SOURCE_DIR}/include -I${CMAKE_SOURCE_DIR}
          ${MULTIARCH_INC}
          -c ${BPF_SRC} -o ${BPF_OBJ}
  DEPENDS ${BPF_SRC} ${VMLINUX_DEP}
  VERBATIM)

# 2. Skeleton header. Written to src/user/ (same place the old Makefile used),
#    so a stale skeleton from an old build is overwritten, never picked up.
set(SKEL_H ${CMAKE_SOURCE_DIR}/src/user/kguard.skel.h)
add_custom_command(
  OUTPUT ${SKEL_H}
  COMMAND sh -c "\"$0\" gen skeleton \"$1\" > \"$2\"" ${BPFTOOL_EXE} ${BPF_OBJ} ${SKEL_H}
  DEPENDS ${BPF_OBJ}
  VERBATIM)
add_custom_target(kguard_skel DEPENDS ${SKEL_H})

# 3. User-space monitor
add_executable(monitor src/user/monitor.c)
add_dependencies(monitor kguard_skel sensitive_keywords_header)
target_include_directories(monitor PRIVATE ${CMAKE_SOURCE_DIR}/src/user ${GEN_DIR} ${LIBBPF_INCLUDE_DIRS})
target_compile_options(monitor PRIVATE -O2 -g)
target_link_libraries(monitor PRIVATE ${LIBBPF_LIBRARIES} ${ELF_LIB} ${Z_LIB} m)
set_target_properties(monitor PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_SOURCE_DIR})
