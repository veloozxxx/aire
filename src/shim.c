// Thin C shim over libcapstone. Direct Zig `extern fn cs_open` crashes
// inside libcapstone on this machine (verified: same call from C works,
// from Zig extern decl segfaults in cs_open); the C call path works.
#include <capstone/capstone.h>
#include <string.h>

void *aire_cs_open(int arch, int mode) {
    csh h;
    if (cs_open((cs_arch)arch, (cs_mode)mode, &h) != CS_ERR_OK) return NULL;
    // Detail stays off: the plain disassembly path needs no cs_detail, and
    // keeping it off avoids per-instruction allocations inside capstone.
    cs_option(h, CS_OPT_DETAIL, CS_OPT_OFF);
    // Intel syntax is an x86-only option. CS_OPT_SYNTAX_DEFAULT (0) is the
    // right setting for ARM/MIPS/PPC/RISC-V/SystemZ/SPARC.
    if (arch == CS_ARCH_X86) {
        cs_option(h, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    }
    return (void *)h;
}

int aire_cs_disasm(void *handle, const unsigned char *code, size_t len,
                   unsigned long long addr, cs_insn *out, size_t cap) {
    cs_insn *insn = NULL;
    size_t n = cs_disasm((csh)handle, code, len, addr, cap, &insn);
    if (n == 0) return 0;
    memcpy(out, insn, n * sizeof(cs_insn));
    cs_free(insn, n);
    return (int)n;
}

void aire_cs_close(void *handle) {
    csh h = (csh)handle;
    cs_close(&h);
}
