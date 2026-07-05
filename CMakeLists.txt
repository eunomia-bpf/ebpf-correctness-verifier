cmake_minimum_required(VERSION 3.20)

project(ebpf_correctness_verifier LANGUAGES CXX)

option(EBPF_TV_BUILD_SMT_SMOKE "Build eBPF SMT semantics smoke tests" ON)

add_executable(ebpf-tv
  "${CMAKE_CURRENT_SOURCE_DIR}/tools/ebpf_tv.cc"
)
target_compile_features(ebpf-tv PRIVATE cxx_std_17)

enable_testing()
find_program(BASH_EXECUTABLE NAMES bash REQUIRED)

add_test(NAME ebpf_tv_cli_smoke
  COMMAND "${BASH_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_smoke.sh"
    "$<TARGET_FILE:ebpf-tv>"
)

if (EBPF_TV_BUILD_SMT_SMOKE)
  find_path(Z3_INCLUDE_DIR NAMES z3++.h REQUIRED)
  find_library(Z3_LIBRARY NAMES z3 REQUIRED)

  set(EBPF_SMT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/ebpf_smt")
  set(EBPF_SMT_CORE_SOURCES
    "${EBPF_SMT_DIR}/src/utils.cc"
    "${EBPF_SMT_DIR}/src/inout.cc"
    "${EBPF_SMT_DIR}/src/raw_program_loader.cc"
    "${EBPF_SMT_DIR}/src/isa/inst.cc"
    "${EBPF_SMT_DIR}/src/isa/inst_var.cc"
    "${EBPF_SMT_DIR}/src/isa/prog.cc"
    "${EBPF_SMT_DIR}/src/isa/ebpf/inst.cc"
    "${EBPF_SMT_DIR}/src/isa/ebpf/inst_var.cc"
    "${EBPF_SMT_DIR}/src/isa/ebpf/inst_codegen.cc"
    "${EBPF_SMT_DIR}/src/isa/ebpf/canonicalize.cc"
    "${EBPF_SMT_DIR}/src/verify/cfg.cc"
    "${EBPF_SMT_DIR}/src/verify/smt_prog.cc"
    "${EBPF_SMT_DIR}/src/verify/validator.cc"
    "${EBPF_SMT_DIR}/src/verify/z3client.cc"
  )

  add_executable(ebpf_smt_inst_codegen_test
    "${EBPF_SMT_DIR}/src/isa/ebpf/inst_codegen_test.cc"
    "${EBPF_SMT_DIR}/src/utils.cc"
    "${EBPF_SMT_DIR}/src/isa/ebpf/inst_codegen.cc"
    "${EBPF_SMT_DIR}/src/isa/inst.cc"
    "${EBPF_SMT_DIR}/src/isa/inst_var.cc"
    "${EBPF_SMT_DIR}/src/isa/ebpf/inst_var.cc"
  )
  target_compile_features(ebpf_smt_inst_codegen_test PRIVATE cxx_std_17)
  target_compile_definitions(ebpf_smt_inst_codegen_test PRIVATE ISA_EBPF)
  target_include_directories(ebpf_smt_inst_codegen_test PRIVATE
    "${EBPF_SMT_DIR}"
    "${Z3_INCLUDE_DIR}"
  )
  target_link_libraries(ebpf_smt_inst_codegen_test PRIVATE "${Z3_LIBRARY}")

  add_executable(smt_ebpf_equiv
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/smt_equiv.cc"
    ${EBPF_SMT_CORE_SOURCES}
  )
  target_compile_features(smt_ebpf_equiv PRIVATE cxx_std_17)
  target_compile_definitions(smt_ebpf_equiv PRIVATE ISA_EBPF)
  target_include_directories(smt_ebpf_equiv PRIVATE
    "${EBPF_SMT_DIR}"
    "${Z3_INCLUDE_DIR}"
  )
  target_link_libraries(smt_ebpf_equiv PRIVATE "${Z3_LIBRARY}")

  add_test(NAME ebpf_smt_inst_codegen_test COMMAND ebpf_smt_inst_codegen_test)
  add_test(NAME smt_equiv_smoke
    COMMAND "${BASH_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/smt_equiv_smoke.sh"
      "$<TARGET_FILE:smt_ebpf_equiv>"
      "$<TARGET_FILE:ebpf-tv>"
  )
  add_test(NAME ebpf_tv_smt_cli_integration
    COMMAND "${BASH_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/smt_cli_integration.sh"
      "$<TARGET_FILE:smt_ebpf_equiv>"
      "$<TARGET_FILE:ebpf-tv>"
      "${CMAKE_CURRENT_SOURCE_DIR}"
  )
  add_test(NAME ebpf_tv_real_app_corpus
    COMMAND "${BASH_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/real_app_corpus.sh"
      "$<TARGET_FILE:smt_ebpf_equiv>"
      "$<TARGET_FILE:ebpf-tv>"
      "${CMAKE_CURRENT_SOURCE_DIR}"
  )
endif ()
