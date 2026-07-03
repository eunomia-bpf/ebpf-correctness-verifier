#pragma once

#include <vector>
#include <iostream>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <chrono>

using namespace std;

#if !ISA_EBPF
#error "lib/ebpf_smt only supports the eBPF ISA"
#endif

typedef int64_t reg_t;
typedef int32_t op_t;
#define NUM_REG_BITS 64

#define NUM_ADDR_BITS 64
#define NUM_BYTE_BITS 8

#define NOW chrono::steady_clock::now()
#define DUR(t1, t2) chrono::duration <double, micro> (t2 - t1).count()

#define H32(v) (0xffffffff00000000 & (v))
#define H48(v) (0xffffffffffff0000 & (v))
#define L5(v)  (0x000000000000001f & (v))
#define L6(v)  (0x000000000000003f & (v))
#define L16(v) (0x000000000000ffff & (v))
#define L32(v) (0x00000000ffffffff & (v))

#define RAISE_EXCEPTION(x) {\
  string err_msg = string(x) + string(" has not been implemented"); \
  cerr << err_msg << endl;\
  throw (err_msg); \
}

void print_test_res(bool res, string test_name);
ostream& operator<<(ostream& out, const vector<double>& vec);
void split_string(const string& s, vector<string>& v, const string& c);
unsigned int pop_count_asm(unsigned int x);
bool is_little_endian();
// convert uint8_t vector to hex string
// e.g. addr[2] = {0x1, 0xff}, hex string: "01ff"
string uint8_t_vec_2_hex_str(const vector<uint8_t>& a);

enum LOGGER_LEVEL {
  LOGGER_ERROR = 0,
  LOGGER_DEBUG,
};

class logger_class {
 private:
  int least_print_level = LOGGER_ERROR;
 public:
  void set_least_print_level(int level) {least_print_level = level;}
  bool is_print_level(int level) {return (level <= least_print_level);}
};

extern logger_class logger;
