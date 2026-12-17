#include <cstring>
#include <cstdlib>
// Vulnerable fixture: intentionally unsafe patterns for scanner tests.
// Never compile-and-run this as a real program; tests only scan/compile-check.
void copy_name(char* dst, const char* src) { strcpy(dst, src); }
void run_cmd(const char* cmd) { system(cmd); }
