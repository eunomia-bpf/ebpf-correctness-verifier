#pragma once

#include "src/isa/ebpf/inst.h"

void read_raw_insns(inst** program, const char* insn_file);
void init_raw_program_from_file(inst** program, const char* insn_file,
                                const char* map_file, const char* desc_file);
void init_raw_program_pair_from_files(inst** old_program, inst** new_program,
                                      const char* old_insn_file,
                                      const char* new_insn_file,
                                      const char* map_file,
                                      const char* desc_file,
                                      int* old_len, int* new_len);
