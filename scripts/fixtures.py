#!/usr/bin/env python3
"""Generate tiny, valid ELF/PE/Mach-O samples with known facts.

The point is a corpus that travels: no samples from this machine are needed,
so `scripts/ci.sh` can prove every parser and every op anywhere. Each file is
hand-assembled with the minimum a real loader/tool needs, and every fact the
checks assert is decided here (addresses, names, counts), not inferred.

Usage: scripts/fixtures.py <output-dir>
Writes:  sample.elf  sample.exe  sample.dylib
"""
import os
import struct
import sys

BASE_ELF = 0x400000
BASE_PE = 0x140000000


# --------------------------------------------------------------------------- ELF
def build_elf():
    """ET_EXEC x86_64: .text, .rodata, DT_NEEDED, one undefined import,
    one RELATIVE relocation, one named function in .symtab."""
    secs = []          # (name, type, flags, data, link, info, align, entsize)
    shstr = b"\x00"

    def add_shstr(name):
        nonlocal shstr
        off = len(shstr)
        shstr += name.encode() + b"\x00"
        return off

    text_va = BASE_ELF + 0x200
    # 0x200: push rbp; mov rbp,rsp; call 0x220; xor eax,eax; pop rbp; ret
    code = bytearray(b"\x55\x48\x89\xe5")
    code += b"\xe8" + struct.pack("<i", (text_va + 0x20) - (text_va + 4 + 5))
    code += b"\x31\xc0\x5d\xc3"
    code += b"\x90" * (0x220 - (text_va + len(code)))
    code += b"\x90\xc3"  # 0x220: nop; ret  (call target)
    text = bytes(code)

    rodata = b"aire-synthetic-elf\x00" + (bytes(b ^ 0x5A for b in b"aire-xor-secret\x00") + b"\x00") * 24
    # place() aligns to 8, so the relocation must use the aligned address.
    rodata_va = (text_va + len(text) + 7) // 8 * 8

    dynstr = b"\x00libc.so.6\x00putchar\x00GLIBC_2.2.5\x00"
    needed_off = dynstr.index(b"libc.so.6")
    putchar_off = dynstr.index(b"putchar")
    verstr_off = dynstr.index(b"GLIBC_2.2.5")

    # dynsym: null + one undefined FUNC (st_shndx 0)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", putchar_off, 0x12, 0, 0, 0, 0)

    dynamic = struct.pack("<qQ", 1, needed_off) + struct.pack("<qQ", 0, 0)

    # .gnu.version gives each dynsym a version index; .gnu.version_r maps
    # index 2 to libc.so.6, which is how imports get attributed to a library.
    versym = struct.pack("<HH", 0, 2)
    verneed = struct.pack("<HHIII", 1, 1, needed_off, 16, 0)
    verneed += struct.pack("<IHHII", 0x0D1D6, 0, 2, verstr_off, 0)

    rela = struct.pack("<QQq", rodata_va, 8, 0)  # R_X86_64_RELATIVE on .rodata

    strtab = b"\x00aire_entry\x00"
    symtab = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, text_va, len(text))

    # Lay out everything after the headers, 16-byte aligned.
    cur = 0x200
    placed = []

    def place(name, typ, flags, data, link=0, info=0, align=8, entsize=0):
        nonlocal cur
        cur = (cur + align - 1) // align * align
        off = cur
        cur += len(data)
        placed.append(dict(name=name, type=typ, flags=flags, off=off, size=len(data),
                           link=link, info=info, align=align, entsize=entsize))
        return data

    place(".text", 1, 0x6, text, align=16)
    place(".rodata", 1, 0x2, rodata, align=8)
    # Section links are 1-based because section 0 is SHT_NULL.
    idx_dynstr = len(placed) + 1
    place(".dynstr", 3, 0x2, dynstr, align=1)
    idx_dynsym = len(placed) + 1
    place(".dynsym", 11, 0x2, dynsym, link=idx_dynstr, info=1, align=8, entsize=24)
    idx_dynsym_done = len(placed)  # 1-based index of .dynsym
    place(".gnu.version", 0x6FFFFFFF, 0x2, versym, link=idx_dynsym_done, align=2, entsize=2)
    place(".gnu.version_r", 0x6FFFFFFE, 0x2, verneed, link=idx_dynstr, info=1, align=4)
    place(".dynamic", 6, 0x3, dynamic, link=idx_dynstr, align=8, entsize=16)
    place(".rela.dyn", 4, 0x2, rela, link=idx_dynsym, align=8, entsize=24)
    idx_strtab = len(placed) + 1
    place(".strtab", 3, 0, strtab, align=1)
    place(".symtab", 2, 0, symtab, link=idx_strtab, info=1, align=8, entsize=24)

    # The string table itself goes last, after the names it holds are final.
    for sec in placed:
        sec["name_off"] = add_shstr(sec["name"])
    idx_shstr = len(placed) + 1
    shstr_name = add_shstr(".shstrtab")
    place(".shstrtab", 3, 0, shstr, align=1)
    placed[-1]["name_off"] = shstr_name
    placed[-1]["size"] = len(shstr)

    shoff = (placed[-1]["off"] + len(shstr) + 7) // 8 * 8

    # One PT_LOAD mapping the whole file 1:1.
    filesz = shoff
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2, 62, 1, text_va, 0x40, shoff, 0,
        64, 56, 1, 64, len(placed) + 1, idx_shstr,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, BASE_ELF, BASE_ELF, filesz, filesz, 0x1000)

    out = bytearray(filesz)
    out[0:64] = ehdr
    out[0x40:0x40 + 56] = phdr
    for s in placed:
        data = {
            ".text": text, ".rodata": rodata, ".dynstr": dynstr, ".dynsym": dynsym,
            ".gnu.version": versym, ".gnu.version_r": verneed,
            ".dynamic": dynamic, ".rela.dyn": rela, ".strtab": strtab,
            ".symtab": symtab, ".shstrtab": shstr,
        }[s["name"]]
        out[s["off"]:s["off"] + len(data)] = data

    sh = b"\x00" * 64
    for s in placed:
        sh += struct.pack(
            "<IIQQQQIIQQ", s["name_off"], s["type"], s["flags"],
            BASE_ELF + s["off"] if s["off"] else 0, s["off"], s["size"],
            s["link"], s["info"], s["align"], s["entsize"],
        )
    out[shoff:shoff + len(sh)] = sh
    return bytes(out), dict(
        entry=text_va, import_module="libc.so.6", import_name="putchar",
        func="aire_entry", reloc_kind="relative", string="aire-synthetic-elf",
    )


# ---------------------------------------------------------------------------- PE
def build_pe():
    """PE32+ x86_64: .text with one function, .rdata carrying the export
    directory, one import descriptor, one DIR64 base relocation."""
    file_align, sect_align = 0x200, 0x1000
    hdr_size = 0x200

    text_rva, text_raw = 0x1000, 0x200
    rdata_rva, rdata_raw = 0x1200, 0x400

    # .text: mov rax,[rip+8]; ret; ... ; the relocated pointer at +8.
    text = bytearray(b"\x48\x8b\x05\x08\x00\x00\x00\xc3")
    text += b"\x00" * (0x8 - len(text) % 8)
    text += struct.pack("<Q", BASE_PE + rdata_rva)  # 0x1008: absolute pointer
    text += b"\x90" * (0x200 - len(text))

    rdata = bytearray(0x200)
    # Export directory at 0x1200 (40 bytes).
    export_dir_rva = rdata_rva
    funcs_rva = 0x1228
    names_rva = 0x1230
    ords_rva = 0x1238
    struct.pack_into("<IIHHIIIIIII", rdata, 0,
                     0, 0, 0, 0, 0, 1, 1, 1, funcs_rva, names_rva, ords_rva)
    struct.pack_into("<I", rdata, funcs_rva - rdata_rva, text_rva)      # func RVA
    struct.pack_into("<I", rdata, names_rva - rdata_rva, 0x1240)        # name RVA
    struct.pack_into("<H", rdata, ords_rva - rdata_rva, 0)              # ordinal idx
    rdata[0x1240 - rdata_rva:0x1240 - rdata_rva + 18] = b"aire_synthetic\x00\x00"

    # Import descriptor at 0x1260: kernel32.dll!ExitProcess.
    desc_rva = 0x1260
    # ILT and IAT each need a zero terminator slot; the DLL name lives between them.
    ilt_rva, dll_rva, iat_rva, hint_rva = 0x1290, 0x12A0, 0x12B0, 0x12C0
    struct.pack_into("<IIIII", rdata, desc_rva - rdata_rva,
                     ilt_rva, 0, 0, dll_rva, iat_rva)
    struct.pack_into("<Q", rdata, ilt_rva - rdata_rva, hint_rva)   # slot 0
    struct.pack_into("<Q", rdata, ilt_rva - rdata_rva + 8, 0)      # terminator
    struct.pack_into("<Q", rdata, iat_rva - rdata_rva, hint_rva)   # slot 0
    struct.pack_into("<Q", rdata, iat_rva - rdata_rva + 8, 0)      # terminator
    rdata[dll_rva - rdata_rva:dll_rva - rdata_rva + 13] = b"kernel32.dll\x00"
    struct.pack_into("<H", rdata, hint_rva - rdata_rva, 0)
    rdata[hint_rva - rdata_rva + 2:hint_rva - rdata_rva + 14] = b"ExitProcess\x00"

    # Base relocations at 0x12D0: one DIR64 at RVA 0x1008.
    reloc_rva = 0x12D0
    block = struct.pack("<IIHH", text_rva, 12, (10 << 12) | 0x008, 0)
    rdata[reloc_rva - rdata_rva:reloc_rva - rdata_rva + len(block)] = block

    # Headers.
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)

    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 240, 0x0022)

    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    opt[2] = 1  # linker major
    struct.pack_into("<I", opt, 16, text_rva)          # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, text_rva)          # BaseOfCode
    struct.pack_into("<Q", opt, 24, BASE_PE)           # ImageBase
    struct.pack_into("<I", opt, 32, sect_align)
    struct.pack_into("<I", opt, 36, file_align)
    struct.pack_into("<H", opt, 40, 6)                 # MajorOSVersion
    struct.pack_into("<H", opt, 48, 6)                 # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, 0x2000)            # SizeOfImage
    struct.pack_into("<I", opt, 60, hdr_size)          # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)                 # Subsystem: console
    struct.pack_into("<H", opt, 70, 0x8160)            # DllCharacteristics
    struct.pack_into("<Q", opt, 72, 0x100000)          # stack reserve
    struct.pack_into("<Q", opt, 80, 0x1000)
    struct.pack_into("<Q", opt, 88, 0x100000)
    struct.pack_into("<Q", opt, 96, 0x1000)
    struct.pack_into("<I", opt, 108, 16)               # NumberOfRvaAndSizes
    dirs = [(0, 0)] * 16
    dirs[0] = (export_dir_rva, 40)   # export
    dirs[1] = (desc_rva, 40)         # import (descriptor + null terminator)
    dirs[5] = (reloc_rva, len(block))
    for i, (rva, size) in enumerate(dirs):
        struct.pack_into("<II", opt, 112 + i * 8, rva, size)

    def sect(name, vsize, rva, raw_size, raw_ptr, chars):
        return struct.pack("<8sIIIIIIHHI", name, vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

    sects = sect(b".text", 0x200, text_rva, 0x200, text_raw, 0x60000020)
    sects += sect(b".rdata", 0x200, rdata_rva, 0x200, rdata_raw, 0x40000040)

    out = bytearray(0x600)
    out[0:64] = dos
    out[0x40:0x44] = b"PE\x00\x00"
    out[0x44:0x44 + 20] = coff
    out[0x58:0x58 + 240] = opt
    out[0x148:0x148 + len(sects)] = sects
    out[text_raw:text_raw + 0x200] = text
    out[rdata_raw:rdata_raw + 0x200] = rdata
    return bytes(out), dict(
        entry=BASE_PE + text_rva, import_module="kernel32.dll",
        import_name="ExitProcess", export_name="aire_synthetic",
        reloc_kind="abs64", func_name="aire_synthetic",
    )


# ------------------------------------------------------------------------ Mach-O
def build_macho():
    """Thin MH_DYLIB x86_64: __TEXT/__text + __cstring, one export and one
    undefined import bound to libSystem via LC_LOAD_DYLIB."""
    le = "<"
    text_addr, text_off, text_size = 0x200, 0x200, 0x20
    text = bytearray(b"\x55\x48\x89\xe5")
    text += b"\xe8" + struct.pack("<i", 0x210 - (text_addr + 4 + 5))
    text += b"\x31\xc0\x5d\xc3"
    text += b"\x90" * (text_size - len(text))

    cstring = b"aire-synthetic-macho\x00"
    cstring_addr = 0x300
    cstring_off = 0x300

    symoff, nsyms = 0x400, 2
    stroff = symoff + nsyms * 16
    strtab = b"\x00_aire_synth\x00_putchar\x00"
    nlist = b""
    nlist += struct.pack("<IBBHQ", 1, 0x0F, 1, 1, text_addr)      # _aire_synth: N_SECT|N_EXT
    # Undefined import: N_UNDF|N_EXT, n_sect 0, library ordinal 1 in n_desc.
    nlist += struct.pack("<IBBHQ", 1 + len("_aire_synth\x00"), 0x01, 0, 0x100, 0)
    linkedit_size = len(nlist) + len(strtab)

    # LC_LOAD_DYLIB: name "/usr/lib/libSystem.B.dylib"
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_size = (24 + len(dylib_name) + 7) // 8 * 8
    dylib_cmd = struct.pack("<IIIIII", 0xC, dylib_size, 24, 0, 0x10000, 0x10000)
    dylib_cmd += dylib_name.ljust(dylib_size - 24, b"\x00")

    seg_text = struct.pack("<II16sQQQQiiII", 0x19, 72 + 160, b"__TEXT",
                           0, 0x1000, 0, 0x1000, 5, 5, 2, 0)
    seg_text += struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT",
                            text_addr, text_size, text_off, 4, 0, 0, 0x80000400, 0, 0, 0)
    seg_text += struct.pack("<16s16sQQIIIIIIII", b"__cstring", b"__TEXT",
                            cstring_addr, len(cstring), cstring_off, 3, 0, 0, 2, 0, 0, 0)
    link_off = 0x1000
    seg_link = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__LINKEDIT",
                           0x1000, 0x1000, link_off, linkedit_size, 1, 1, 0, 0)
    symtab_cmd = struct.pack("<IIIIII", 0x2, 24, symoff, nsyms, stroff, len(strtab))

    cmds = seg_text + seg_link + dylib_cmd + symtab_cmd
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 6, 4, len(cmds), 0x00200085, 0)
    out = bytearray(link_off + linkedit_size)
    out[0:32] = header
    out[32:32 + len(cmds)] = cmds
    out[text_off:text_off + text_size] = text
    out[cstring_off:cstring_off + len(cstring)] = cstring
    out[symoff:symoff + len(nlist)] = nlist
    out[stroff:stroff + len(strtab)] = strtab
    return bytes(out), dict(
        entry=text_addr, import_module="/usr/lib/libSystem.B.dylib",
        import_name="_putchar", export_name="_aire_synth",
        string="aire-synthetic-macho",
    )


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    for name, builder in (("sample.elf", build_elf), ("sample.exe", build_pe),
                          ("sample.dylib", build_macho)):
        data, facts = builder()
        path = os.path.join(outdir, name)
        with open(path, "wb") as f:
            f.write(data)
        print(f"{path}  {len(data)} bytes  {facts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
