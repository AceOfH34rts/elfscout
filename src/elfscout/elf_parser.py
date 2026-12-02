"""Pure-Python ELF32/ELF64 binary structure parser.

No external tools are invoked: headers, program headers, section headers,
symbol tables, dynamic tags, GNU notes and relocation tables are decoded
directly from the file bytes. Malformed input raises :class:`ValueError`
instead of leaking ``struct.error`` or walking off the end of the buffer.

Section headers are treated as an *optimisation*, not a requirement. When they
are absent (``strip --strip-all``-hardened production images, sstrip, packers)
the dynamic segment is still walked through ``PT_DYNAMIC``, the dynamic string
table and symbol table are resolved through ``DT_STRTAB``/``DT_SYMTAB``, symbol
counts come from ``DT_HASH`` or ``DT_GNU_HASH``, and relocations are read from
``DT_RELA``/``DT_REL``/``DT_JMPREL``. Stripped binaries therefore keep their
canary, PIE, RPATH and textrel verdicts.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

ELF_MAGIC = b"\x7fELF"

ET_MAP = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
EM_MAP = {
    0: "None",
    1: "AT&T WE 32100",
    2: "SPARC",
    3: "i386",
    4: "Motorola 68000",
    5: "Motorola 88000",
    7: "Intel 80860",
    8: "MIPS",
    10: "MIPS RS3000 LE",
    15: "HP PA-RISC",
    18: "SPARC v8+",
    20: "PowerPC",
    21: "PowerPC64",
    22: "S390",
    40: "ARM",
    42: "SuperH",
    43: "SPARC v9",
    50: "IA-64",
    62: "x86_64",
    76: "Axis CRIS",
    88: "M32R",
    92: "OpenRISC",
    94: "Xtensa",
    113: "Altera Nios II",
    183: "AArch64",
    189: "MicroBlaze",
    243: "RISC-V",
    247: "BPF",
    258: "LoongArch",
}
OSABI_MAP = {
    0: "System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "Linux",
    6: "Solaris",
    7: "AIX",
    8: "IRIX",
    9: "FreeBSD",
    12: "OpenBSD",
    13: "OpenVMS",
    14: "NSK",
    15: "AROS",
    16: "FenixOS",
    17: "CloudABI",
}

# Program header types.
PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_SHLIB = 5
PT_PHDR = 6
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# Section types.
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11
SHT_GNU_HASH = 0x6FFFFFF6
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF

SHT_MAP_FALLBACK = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    10: "SHLIB",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    16: "PREINIT_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFD: "GNU_VERDEF",
    0x6FFFFFFE: "GNU_VERNEED",
    0x6FFFFFFF: "GNU_VERSYM",
}

# Section flags.
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_MERGE = 0x10
SHF_STRINGS = 0x20
SHF_TLS = 0x400

# Dynamic tags.
DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_INIT = 12
DT_FINI = 13
DT_SONAME = 14
DT_RPATH = 15
DT_SYMBOLIC = 16
DT_REL = 17
DT_RELSZ = 18
DT_RELENT = 19
DT_PLTREL = 20
DT_TEXTREL = 22
DT_JMPREL = 23
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_GNU_HASH = 0x6FFFFEF5
DT_FLAGS_1 = 0x6FFFFFFB
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF

DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

# Sentinel values that redirect the real count into section header zero.
PN_XNUM = 0xFFFF
SHN_XINDEX = 0xFFFF
SHN_UNDEF = 0

SYM_BIND = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
SYM_TYPE = {
    0: "NOTYPE",
    1: "OBJECT",
    2: "FUNC",
    3: "SECTION",
    4: "FILE",
    5: "COMMON",
    6: "TLS",
    10: "GNU_IFUNC",
}

STT_OBJECT = 1
STT_FUNC = 2
STT_GNU_IFUNC = 10

RELOC_SECTION_TYPES = (SHT_RELA, SHT_REL)

# R_<arch>_JUMP_SLOT relocation types, so PLT counts survive stripped sections.
JUMP_SLOT_TYPES = {
    3: 7,  # i386 R_386_JMP_SLOT
    8: 127,  # MIPS R_MIPS_JUMP_SLOT
    20: 21,  # PowerPC R_PPC_JMP_SLOT
    21: 21,  # PowerPC64 R_PPC64_JMP_SLOT
    22: 10,  # S390 R_390_JMP_SLOT
    40: 22,  # ARM R_ARM_JUMP_SLOT
    62: 7,  # x86_64 R_X86_64_JUMP_SLOT
    183: 1026,  # AArch64 R_AARCH64_JUMP_SLOT
    243: 5,  # RISC-V R_RISCV_JUMP_SLOT
    258: 5,  # LoongArch R_LARCH_JUMP_SLOT
}

MAX_DYNAMIC_SYMBOLS = 1_000_000


@dataclass
class ProgramHeader:
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_memsz: int

    @property
    def perms(self) -> str:
        r = "R" if (self.p_flags & PF_R) else "-"
        w = "W" if (self.p_flags & PF_W) else "-"
        x = "X" if (self.p_flags & PF_X) else "-"
        return f"{r}{w}{x}"


@dataclass
class SectionHeader:
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_entsize: int

    @property
    def perms(self) -> str:
        a = "A" if (self.sh_flags & SHF_ALLOC) else "-"
        w = "W" if (self.sh_flags & SHF_WRITE) else "-"
        x = "X" if (self.sh_flags & SHF_EXECINSTR) else "-"
        return f"{a}{w}{x}"


@dataclass
class SymbolEntry:
    name: str
    value: int
    size: int
    bind: int
    sym_type: int
    shndx: int
    table: str

    @property
    def bind_name(self) -> str:
        return SYM_BIND.get(self.bind, str(self.bind))

    @property
    def type_name(self) -> str:
        return SYM_TYPE.get(self.sym_type, str(self.sym_type))


@dataclass
class Relocation:
    section: str
    offset: int
    reloc_type: int
    sym_index: int
    addend: int
    is_plt: bool
    target_section: str | None = None

    @property
    def targets_exec_text(self) -> bool:
        return self.target_section is not None


@dataclass
class ElfBinary:
    path: str
    bits: int
    little_endian: bool
    elf_type: str
    machine: str
    entry: int
    interpreter: str | None = None
    build_id: str | None = None
    cet_ibt: bool = False
    cet_shstk: bool = False
    needed_libs: list[str] = field(default_factory=list)
    rpath: str | None = None
    runpath: str | None = None
    soname: str | None = None
    textrel: bool = False
    osabi: str = "System V"
    file_size: int = 0
    sha256: str = ""
    setuid: bool = False
    setgid: bool = False
    dt_flags: int = 0
    dt_flags_1: int = 0
    has_bind_now_tag: bool = False
    has_cet_note: bool = False
    segments: list[ProgramHeader] = field(default_factory=list)
    sections: list[SectionHeader] = field(default_factory=list)
    symbols: list[SymbolEntry] = field(default_factory=list)
    relocations: list[Relocation] = field(default_factory=list)
    dynamic_tags: dict[int, int] = field(default_factory=dict)
    machine_id: int = 0
    raw: bytes = field(default=b"", repr=False, compare=False)

    # ---- derived views -----------------------------------------------------
    @property
    def has_section_headers(self) -> bool:
        return bool(self.sections)

    @property
    def has_symtab(self) -> bool:
        return any(sec.sh_type == SHT_SYMTAB for sec in self.sections)

    @property
    def stripped(self) -> bool:
        """True when no static symbol table is present (``.symtab`` gone)."""
        return not self.has_symtab

    @property
    def plt_relocations(self) -> int:
        return sum(1 for r in self.relocations if r.is_plt)

    @property
    def text_relocations(self) -> int:
        return sum(1 for r in self.relocations if r.targets_exec_text)

    @property
    def dynamic_symbols(self) -> list[SymbolEntry]:
        return [s for s in self.symbols if s.table == "dynsym"]

    @property
    def static_symbols(self) -> list[SymbolEntry]:
        return [s for s in self.symbols if s.table == "symtab"]

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        """Map a virtual address to a file offset through the PT_LOAD map."""
        for ph in self.segments:
            if ph.p_type != PT_LOAD:
                continue
            if ph.p_vaddr <= vaddr < ph.p_vaddr + ph.p_filesz:
                return ph.p_offset + (vaddr - ph.p_vaddr)
        return None

    def segment_for_vaddr(self, addr: int) -> ProgramHeader | None:
        for ph in self.segments:
            if ph.p_type == PT_LOAD and ph.p_vaddr <= addr < ph.p_vaddr + ph.p_memsz:
                return ph
        return None

    def contains_vaddr(self, addr: int) -> SectionHeader | None:
        for sec in self.sections:
            if not (sec.sh_flags & SHF_ALLOC) or sec.sh_size == 0:
                continue
            if sec.sh_addr <= addr < sec.sh_addr + sec.sh_size:
                return sec
        return None


# --------------------------------------------------------------------------- #
# Low-level readers
# --------------------------------------------------------------------------- #
def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _unpack(fmt: str, raw: bytes, offset: int, path: Path) -> tuple:
    try:
        return struct.unpack_from(fmt, raw, offset)
    except struct.error as exc:  # truncated buffer / bad offset
        raise ValueError(
            f"{path}: truncated or malformed structure at offset {offset:#x}"
        ) from exc


def _shdr_size(bits: int) -> int:
    return 64 if bits == 64 else 40


def _phdr_size(bits: int) -> int:
    return 56 if bits == 64 else 32


def _read_shdr(raw: bytes, offset: int, bits: int, endian: str, path: Path):
    """Return the raw tuple of a section header, without resolving its name."""
    if bits == 64:
        return _unpack(f"{endian}IIQQQQIIQQ", raw, offset, path)
    return _unpack(f"{endian}IIIIIIIIII", raw, offset, path)


def _parse_notes(data: bytes, endian: str, info: ElfBinary) -> None:
    pos = 0
    while pos + 12 <= len(data):
        try:
            namesz, descsz, ntype = struct.unpack_from(f"{endian}III", data, pos)
        except struct.error:
            break
        pos += 12
        if namesz > len(data) or descsz > len(data):
            break
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if pos + name_aligned + desc_aligned > len(data):
            break
        owner = data[pos : pos + namesz].rstrip(b"\x00").decode("ascii", errors="ignore")
        desc = data[pos + name_aligned : pos + name_aligned + descsz]
        pos += name_aligned + desc_aligned

        if owner != "GNU" or not desc:
            continue
        if ntype == 3:  # NT_GNU_BUILD_ID
            info.build_id = desc.hex()
        elif ntype == 5:  # NT_GNU_PROPERTY_TYPE_0
            info.has_cet_note = True
            p = 0
            align = 8 if info.bits == 64 else 4
            while p + 8 <= len(desc):
                try:
                    pr_type, pr_datasz = struct.unpack_from(f"{endian}II", desc, p)
                except struct.error:
                    break
                p += 8
                if pr_type == 0xC0000002 and pr_datasz >= 4 and p + 4 <= len(desc):
                    feat = struct.unpack_from(f"{endian}I", desc, p)[0]
                    info.cet_ibt = bool(feat & 0x1)
                    info.cet_shstk = bool(feat & 0x2)
                p += (pr_datasz + (align - 1)) & ~(align - 1)


# --------------------------------------------------------------------------- #
# Symbol / relocation table readers (shared by section and dynamic paths)
# --------------------------------------------------------------------------- #
def _parse_symbol_table(
    raw: bytes,
    offset: int,
    size: int,
    entsize: int,
    strtab: bytes,
    bits: int,
    endian: str,
    path: Path,
    label: str,
    info: ElfBinary,
    max_count: int | None = None,
) -> int:
    expected = 24 if bits == 64 else 16
    if entsize < expected or offset < 0 or offset >= len(raw):
        return 0
    count = size // entsize
    if max_count is not None:
        count = min(count, max_count)
    count = min(count, max(0, (len(raw) - offset) // entsize), MAX_DYNAMIC_SYMBOLS)

    seen: set[tuple[str, int, int]] = {
        (s.name, s.value, s.shndx) for s in info.symbols if s.table == label
    }
    added = 0
    for idx in range(count):
        soff = offset + idx * entsize
        try:
            if bits == 64:
                st_name, st_info, _st_other, st_shndx, st_value, st_size = _unpack(
                    f"{endian}IBBHQQ", raw, soff, path
                )
            else:
                st_name, st_value, st_size, st_info, _st_other, st_shndx = _unpack(
                    f"{endian}IIIBBH", raw, soff, path
                )
        except ValueError:
            break
        sname = _read_cstr(strtab, st_name)
        if not sname:
            continue
        key = (sname, st_value, st_shndx)
        if key in seen:
            continue
        seen.add(key)
        info.symbols.append(
            SymbolEntry(
                name=sname,
                value=st_value,
                size=st_size,
                bind=st_info >> 4,
                sym_type=st_info & 0xF,
                shndx=st_shndx,
                table=label,
            )
        )
        added += 1
    return added


def _reloc_info_fields(r_info: int, bits: int) -> tuple[int, int]:
    if bits == 64:
        return r_info >> 32, r_info & 0xFFFFFFFF
    return r_info >> 8, r_info & 0xFF


def _parse_reloc_table(
    raw: bytes,
    offset: int,
    size: int,
    entsize: int,
    is_rela: bool,
    bits: int,
    endian: str,
    path: Path,
    label: str,
    is_plt: bool,
    info: ElfBinary,
) -> int:
    if bits == 64:
        rela_fmt, rel_fmt = f"{endian}QQq", f"{endian}QQ"
        expected = 24 if is_rela else 16
    else:
        rela_fmt, rel_fmt = f"{endian}IIi", f"{endian}II"
        expected = 12 if is_rela else 8
    if entsize < expected or offset < 0 or offset >= len(raw):
        return 0
    count = min(size // entsize, max(0, (len(raw) - offset) // entsize))
    added = 0
    for idx in range(count):
        off = offset + idx * entsize
        try:
            if is_rela:
                r_offset, r_info, r_addend = _unpack(rela_fmt, raw, off, path)
            else:
                r_offset, r_info = _unpack(rel_fmt, raw, off, path)
                r_addend = 0
        except ValueError:
            break
        sym_index, r_type = _reloc_info_fields(r_info, bits)
        plt = is_plt or r_type == JUMP_SLOT_TYPES.get(info.machine_id)
        info.relocations.append(
            Relocation(label, r_offset, r_type, sym_index, r_addend, plt)
        )
        added += 1
    return added


def _dynamic_symbol_count(
    info: ElfBinary, raw: bytes, path: Path
) -> int | None:
    """Derive the dynamic symbol count from DT_HASH or DT_GNU_HASH."""
    endian = "<" if info.little_endian else ">"
    hash_v = info.dynamic_tags.get(DT_HASH)
    if hash_v is not None:
        off = info.vaddr_to_offset(hash_v)
        if off is not None and off + 8 <= len(raw):
            _nbucket, nchain = _unpack(f"{endian}II", raw, off, path)
            return min(int(nchain), MAX_DYNAMIC_SYMBOLS)

    gnu_v = info.dynamic_tags.get(DT_GNU_HASH)
    if gnu_v is None:
        return None
    off = info.vaddr_to_offset(gnu_v)
    if off is None or off + 16 > len(raw):
        return None
    nbuckets, symoffset, bloom_size, _bloom_shift = _unpack(f"{endian}IIII", raw, off, path)
    if nbuckets > 100_000 or bloom_size > 100_000:
        return None
    word = 8 if info.bits == 64 else 4
    buckets_off = off + 16 + bloom_size * word
    chain_off = buckets_off + nbuckets * 4
    if buckets_off + nbuckets * 4 > len(raw):
        return None
    if nbuckets == 0:
        return int(symoffset)

    buckets = _unpack(f"{endian}{nbuckets}I", raw, buckets_off, path)
    max_sym = max(buckets)
    if max_sym < symoffset:
        return int(symoffset)
    idx = int(max_sym)
    steps = 0
    while steps < MAX_DYNAMIC_SYMBOLS:
        pos = chain_off + (idx - symoffset) * 4
        if pos + 4 > len(raw):
            break
        val = _unpack(f"{endian}I", raw, pos, path)[0]
        idx += 1
        steps += 1
        if val & 1:
            break
    return idx


# --------------------------------------------------------------------------- #
# Main parser
# --------------------------------------------------------------------------- #
def parse_elf(path: str | Path) -> ElfBinary:
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise ValueError(f"{p}: {exc.strerror or exc}") from exc

    if len(raw) < 16 or raw[:4] != ELF_MAGIC:
        raise ValueError(f"{p}: not a valid ELF file")

    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class not in (1, 2):
        raise ValueError(f"{p}: unsupported ELF class {ei_class}")
    if ei_data not in (1, 2):
        raise ValueError(f"{p}: unsupported ELF endianness {ei_data}")

    bits = 64 if ei_class == 2 else 32
    little = ei_data == 1
    endian = "<" if little else ">"

    header_len = 64 if bits == 64 else 52
    if len(raw) < header_len:
        raise ValueError(f"{p}: truncated ELF{bits} header")

    if bits == 64:
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = _unpack(f"{endian}HHIQQQIHHHHHH", raw, 16, p)
    else:
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = _unpack(f"{endian}HHIIIIIHHHHHH", raw, 16, p)

    info = ElfBinary(
        path=str(p),
        bits=bits,
        little_endian=little,
        elf_type=ET_MAP.get(e_type, f"0x{e_type:x}"),
        machine=EM_MAP.get(e_machine, f"0x{e_machine:x}"),
        machine_id=e_machine,
        entry=e_entry,
        osabi=OSABI_MAP.get(raw[7], f"0x{raw[7]:x}"),
        raw=raw,
    )

    try:
        st = os.stat(p)
        info.file_size = st.st_size
        info.setuid = bool(st.st_mode & 0o4000)
        info.setgid = bool(st.st_mode & 0o2000)
    except OSError:
        info.file_size = len(raw)
    info.sha256 = hashlib.sha256(raw).hexdigest()

    # ---- Section header zero (also carries extended counts) -----------------
    shdr_size = _shdr_size(bits)
    sh0 = None
    if e_shoff and e_shentsize >= shdr_size and e_shoff + shdr_size <= len(raw):
        sh0 = _read_shdr(raw, e_shoff, bits, endian, p)

    sh_count = e_shnum
    if sh_count == 0 and sh0 is not None:
        sh_count = int(sh0[5])  # section zero sh_size holds the real count
    shstrndx = e_shstrndx
    if shstrndx == SHN_XINDEX and sh0 is not None:
        shstrndx = int(sh0[6])  # section zero sh_link
    ph_count = e_phnum
    if ph_count == PN_XNUM and sh0 is not None:
        ph_count = int(sh0[7])  # section zero sh_info

    # ---- Program headers ----------------------------------------------------
    if e_phoff and e_phentsize >= _phdr_size(bits) and ph_count:
        available = (len(raw) - e_phoff) // e_phentsize
        ph_count = min(ph_count, available)
        for i in range(ph_count):
            off = e_phoff + i * e_phentsize
            if bits == 64:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = _unpack(
                    f"{endian}IIQQQQQQ", raw, off, p
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = _unpack(
                    f"{endian}IIIIIIII", raw, off, p
                )
            info.segments.append(
                ProgramHeader(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
            )

            if p_type == PT_INTERP and p_offset + p_filesz <= len(raw):
                info.interpreter = raw[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode(
                    "utf-8", errors="replace"
                )
            elif p_type in (PT_NOTE, PT_GNU_PROPERTY) and p_offset + p_filesz <= len(raw):
                _parse_notes(raw[p_offset : p_offset + p_filesz], endian, info)

    # ---- Section headers ----------------------------------------------------
    raw_shdrs: list[tuple] = []
    if e_shoff and e_shentsize >= shdr_size and sh_count:
        available = (len(raw) - e_shoff) // e_shentsize
        sh_count = min(sh_count, available)
        for i in range(sh_count):
            raw_shdrs.append(
                _read_shdr(raw, e_shoff + i * e_shentsize, bits, endian, p)
            )

    shstrtab = b""
    if 0 <= shstrndx < len(raw_shdrs):
        s_off, s_sz = raw_shdrs[shstrndx][4], raw_shdrs[shstrndx][5]
        if s_off + s_sz <= len(raw):
            shstrtab = raw[s_off : s_off + s_sz]

    for sh in raw_shdrs:
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            _sh_info,
            _sh_addralign,
            sh_entsize,
        ) = sh
        sec_name = _read_cstr(shstrtab, sh_name)
        info.sections.append(
            SectionHeader(
                sec_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize
            )
        )
        if (sec_name.startswith(".note.") or sh_type == SHT_NOTE) and sh_offset + sh_size <= len(raw):
            _parse_notes(raw[sh_offset : sh_offset + sh_size], endian, info)

    # ---- Dynamic section (section first, PT_DYNAMIC fallback) --------------
    dyn_entries: list[tuple[int, int]] = []
    dynstr = b""

    dynsec = next(
        (s for s in info.sections if s.sh_type == SHT_DYNAMIC or s.name == ".dynamic"),
        None,
    )
    if dynsec is not None and dynsec.sh_offset + dynsec.sh_size <= len(raw):
        step = 16 if bits == 64 else 8
        fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
        end = dynsec.sh_offset + dynsec.sh_size
        for off in range(dynsec.sh_offset, end - step + 1, step):
            d_tag, d_val = _unpack(fmt, raw, off, p)
            if d_tag == DT_NULL:
                break
            dyn_entries.append((d_tag, d_val))
        if 0 <= dynsec.sh_link < len(info.sections):
            ds = info.sections[dynsec.sh_link]
            if ds.sh_offset + ds.sh_size <= len(raw):
                dynstr = raw[ds.sh_offset : ds.sh_offset + ds.sh_size]

    if not dyn_entries:
        dynseg = next((ph for ph in info.segments if ph.p_type == PT_DYNAMIC), None)
        if dynseg is not None:
            step = 16 if bits == 64 else 8
            fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
            end = min(dynseg.p_offset + dynseg.p_filesz, len(raw))
            for off in range(dynseg.p_offset, end - step + 1, step):
                d_tag, d_val = _unpack(fmt, raw, off, p)
                if d_tag == DT_NULL:
                    break
                dyn_entries.append((d_tag, d_val))

    for tag, val in dyn_entries:
        info.dynamic_tags.setdefault(tag, val)

    if not dynstr and DT_STRTAB in info.dynamic_tags:
        strtab_v = info.dynamic_tags[DT_STRTAB]
        strtab_off = info.vaddr_to_offset(strtab_v)
        if strtab_off is not None:
            strsz = info.dynamic_tags.get(DT_STRSZ, len(raw) - strtab_off)
            end = min(strtab_off + int(strsz), len(raw))
            dynstr = raw[strtab_off:end]

    for d_tag, d_val in dyn_entries:
        if d_tag == DT_NEEDED:
            info.needed_libs.append(_read_cstr(dynstr, d_val))
        elif d_tag == DT_SONAME:
            info.soname = _read_cstr(dynstr, d_val)
        elif d_tag == DT_RPATH:
            info.rpath = _read_cstr(dynstr, d_val)
        elif d_tag == DT_RUNPATH:
            info.runpath = _read_cstr(dynstr, d_val)
        elif d_tag == DT_TEXTREL:
            info.textrel = True
        elif d_tag == DT_BIND_NOW:
            info.has_bind_now_tag = True
        elif d_tag == DT_FLAGS:
            info.dt_flags |= d_val
        elif d_tag == DT_FLAGS_1:
            info.dt_flags_1 |= d_val

    if info.dt_flags & DF_TEXTREL:
        info.textrel = True

    # ---- Symbol tables: sections, then DT_SYMTAB fallback ------------------
    expected_sym = 24 if bits == 64 else 16
    for sec in info.sections:
        if sec.sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        entsize = sec.sh_entsize or expected_sym
        if not (0 <= sec.sh_link < len(info.sections)):
            continue
        str_sec = info.sections[sec.sh_link]
        if str_sec.sh_offset + str_sec.sh_size > len(raw):
            continue
        strtab = raw[str_sec.sh_offset : str_sec.sh_offset + str_sec.sh_size]
        label = "dynsym" if sec.sh_type == SHT_DYNSYM else "symtab"
        _parse_symbol_table(
            raw,
            sec.sh_offset,
            sec.sh_size,
            entsize,
            strtab,
            bits,
            endian,
            p,
            label,
            info,
        )

    if not info.dynamic_symbols and DT_SYMTAB in info.dynamic_tags and dynstr:
        symtab_v = info.dynamic_tags[DT_SYMTAB]
        symtab_off = info.vaddr_to_offset(symtab_v)
        syment = int(info.dynamic_tags.get(DT_SYMENT, expected_sym)) or expected_sym
        count = _dynamic_symbol_count(info, raw, p)
        if symtab_off is not None and count:
            _parse_symbol_table(
                raw,
                symtab_off,
                count * syment,
                syment,
                dynstr,
                bits,
                endian,
                p,
                "dynsym",
                info,
                max_count=count,
            )

    # ---- Relocations: sections, then DT_RELA/DT_REL/DT_JMPREL fallback -----
    for sec in info.sections:
        if sec.sh_type not in RELOC_SECTION_TYPES:
            continue
        is_rela = sec.sh_type == SHT_RELA
        expected = (24 if is_rela else 16) if bits == 64 else (12 if is_rela else 8)
        entsize = sec.sh_entsize or expected
        _parse_reloc_table(
            raw,
            sec.sh_offset,
            sec.sh_size,
            entsize,
            is_rela,
            bits,
            endian,
            p,
            sec.name,
            ".plt" in sec.name,
            info,
        )

    if not info.relocations:
        relocs = (
            (DT_RELA, DT_RELASZ, DT_RELAENT, True),
            (DT_REL, DT_RELSZ, DT_RELENT, False),
        )
        for vtag, sztag, enttag, is_rela in relocs:
            vaddr = info.dynamic_tags.get(vtag)
            size = info.dynamic_tags.get(sztag)
            if vaddr is None or size is None:
                continue
            off = info.vaddr_to_offset(vaddr)
            if off is None:
                continue
            expected = (24 if is_rela else 16) if bits == 64 else (12 if is_rela else 8)
            entsize = int(info.dynamic_tags.get(enttag, expected)) or expected
            _parse_reloc_table(
                raw, off, int(size), entsize, is_rela, bits, endian, p, ".rela.dyn" if is_rela else ".rel.dyn", False, info
            )

        jmprel = info.dynamic_tags.get(DT_JMPREL)
        pltrelsz = info.dynamic_tags.get(DT_PLTRELSZ)
        if jmprel is not None and pltrelsz is not None:
            off = info.vaddr_to_offset(jmprel)
            plt_kind = int(info.dynamic_tags.get(DT_PLTREL, DT_RELA))
            is_rela = plt_kind != DT_REL
            expected = (24 if is_rela else 16) if bits == 64 else (12 if is_rela else 8)
            if off is not None:
                _parse_reloc_table(
                    raw, off, int(pltrelsz), expected, is_rela, bits, endian, p, ".rela.plt" if is_rela else ".rel.plt", True, info
                )

    _classify_reloc_target(info)
    return info


def _classify_reloc_target(info: ElfBinary) -> None:
    """Mark relocations that patch a non-writable executable region.

    Segment permissions are authoritative at runtime, so they are consulted
    first; section headers are only a fallback for ``ET_REL`` objects.
    """
    if info.elf_type not in ("EXEC", "DYN"):
        return
    for rel in info.relocations:
        seg = info.segment_for_vaddr(rel.offset)
        if seg is not None:
            if (seg.p_flags & PF_X) and not (seg.p_flags & PF_W):
                sec = info.contains_vaddr(rel.offset)
                rel.target_section = sec.name if sec else f"segment@{seg.p_vaddr:#x}"
                info.textrel = True
            continue
        sec = info.contains_vaddr(rel.offset)
        if sec is not None and (sec.sh_flags & SHF_EXECINSTR) and not (sec.sh_flags & SHF_WRITE):
            rel.target_section = sec.name
            info.textrel = True
