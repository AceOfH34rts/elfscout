"""Pure-Python ELF32/ELF64 binary structure parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

ELF_MAGIC = b"\x7fELF"

ET_MAP = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
EM_MAP = {3: "i386", 40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V"}

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNSYM = 11

DT_NEEDED = 1
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000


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


@dataclass
class SymbolEntry:
    name: str
    value: int
    size: int
    bind: int
    sym_type: int
    shndx: int
    table: str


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
    dt_flags: int = 0
    dt_flags_1: int = 0
    has_bind_now_tag: bool = False
    segments: list[ProgramHeader] = field(default_factory=list)
    sections: list[SectionHeader] = field(default_factory=list)
    symbols: list[SymbolEntry] = field(default_factory=list)


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _parse_notes(data: bytes, endian: str, info: ElfBinary) -> None:
    pos = 0
    while pos + 12 <= len(data):
        namesz, descsz, ntype = struct.unpack_from(f"{endian}III", data, pos)
        pos += 12
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if pos + name_aligned + desc_aligned > len(data):
            break
        owner = data[pos : pos + namesz].rstrip(b"\x00").decode("ascii", errors="ignore")
        desc = data[pos + name_aligned : pos + name_aligned + descsz]
        pos += name_aligned + desc_aligned

        if owner == "GNU" and ntype == 3 and desc:
            info.build_id = desc.hex()
        elif owner == "GNU" and ntype == 5:
            p = 0
            align = 8 if info.bits == 64 else 4
            while p + 8 <= len(desc):
                pr_type, pr_datasz = struct.unpack_from(f"{endian}II", desc, p)
                p += 8
                if pr_type == 0xC0000002 and pr_datasz >= 4 and p + 4 <= len(desc):
                    feat = struct.unpack_from(f"{endian}I", desc, p)[0]
                    info.cet_ibt = bool(feat & 0x1)
                    info.cet_shstk = bool(feat & 0x2)
                p += (pr_datasz + (align - 1)) & ~(align - 1)


def parse_elf(path: str | Path) -> ElfBinary:
    p = Path(path)
    raw = p.read_bytes()
    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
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

    if bits == 64:
        if len(raw) < 64:
            raise ValueError(f"{p}: truncated ELF64 header")
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", raw, 16)
        )
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)
        )

    info = ElfBinary(
        path=str(p),
        bits=bits,
        little_endian=little,
        elf_type=ET_MAP.get(e_type, f"0x{e_type:x}"),
        machine=EM_MAP.get(e_machine, f"0x{e_machine:x}"),
        entry=e_entry,
    )

    # Parse program headers
    if e_phoff and e_phnum and e_phentsize:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(raw):
                break
            if bits == 64:
                p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
                    f"{endian}IIQQQQQQ", raw, off
                )
            else:
                p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(
                    f"{endian}IIIIIIII", raw, off
                )
            ph = ProgramHeader(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
            info.segments.append(ph)

            if p_type == PT_INTERP and p_offset + p_filesz <= len(raw):
                info.interpreter = raw[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode(
                    "utf-8", errors="replace"
                )
            elif p_type == PT_NOTE and p_offset + p_filesz <= len(raw):
                _parse_notes(raw[p_offset : p_offset + p_filesz], endian, info)

    # Parse section headers
    raw_shdrs: list[tuple[int, int, int, int, int, int, int, int]] = []
    if e_shoff and e_shnum and e_shentsize:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > len(raw):
                break
            if bits == 64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = (
                    struct.unpack_from(f"{endian}IIQQQQIIQQ", raw, off)
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = (
                    struct.unpack_from(f"{endian}IIIIIIIIII", raw, off)
                )
            raw_shdrs.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))

    shstrtab = b""
    if 0 <= e_shstrndx < len(raw_shdrs):
        _, _, _, _, s_off, s_sz, _, _ = raw_shdrs[e_shstrndx]
        if s_off + s_sz <= len(raw):
            shstrtab = raw[s_off : s_off + s_sz]

    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw_shdrs:
        sec_name = _read_cstr(shstrtab, sh_name)
        info.sections.append(
            SectionHeader(sec_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize)
        )
        if sec_name.startswith(".note.") and sh_offset + sh_size <= len(raw):
            _parse_notes(raw[sh_offset : sh_offset + sh_size], endian, info)

    # Parse symbol tables (.dynsym & .symtab)
    for sec in info.sections:
        if sec.sh_type not in (SHT_SYMTAB, SHT_DYNSYM) or sec.sh_entsize == 0:
            continue
        if not (0 <= sec.sh_link < len(info.sections)):
            continue
        str_sec = info.sections[sec.sh_link]
        if str_sec.sh_offset + str_sec.sh_size > len(raw):
            continue
        strtab = raw[str_sec.sh_offset : str_sec.sh_offset + str_sec.sh_size]
        count = sec.sh_size // sec.sh_entsize
        tbl_label = "dynsym" if sec.sh_type == SHT_DYNSYM else "symtab"

        for idx in range(count):
            soff = sec.sh_offset + idx * sec.sh_entsize
            if soff + sec.sh_entsize > len(raw):
                break
            if bits == 64:
                st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                    f"{endian}IBBHQQ", raw, soff
                )
            else:
                st_name, st_value, st_size, st_info, _, st_shndx = struct.unpack_from(
                    f"{endian}IIIBBH", raw, soff
                )
            sname = _read_cstr(strtab, st_name)
            if sname:
                info.symbols.append(
                    SymbolEntry(
                        name=sname,
                        value=st_value,
                        size=st_size,
                        bind=st_info >> 4,
                        sym_type=st_info & 0xF,
                        shndx=st_shndx,
                        table=tbl_label,
                    )
                )

    # Parse .dynamic tags
    for sec in info.sections:
        if sec.name != ".dynamic" or sec.sh_entsize == 0:
            continue
        dynstr = b""
        if 0 <= sec.sh_link < len(info.sections):
            ds = info.sections[sec.sh_link]
            if ds.sh_offset + ds.sh_size <= len(raw):
                dynstr = raw[ds.sh_offset : ds.sh_offset + ds.sh_size]

        step = 16 if bits == 64 else 8
        fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
        for off in range(sec.sh_offset, sec.sh_offset + sec.sh_size, step):
            if off + step > len(raw):
                break
            d_tag, d_val = struct.unpack_from(fmt, raw, off)
            if d_tag == 0:
                break
            if d_tag == DT_NEEDED:
                info.needed_libs.append(_read_cstr(dynstr, d_val))
            elif d_tag == DT_RPATH:
                info.rpath = _read_cstr(dynstr, d_val)
            elif d_tag == DT_RUNPATH:
                info.runpath = _read_cstr(dynstr, d_val)
            elif d_tag == DT_BIND_NOW:
                info.has_bind_now_tag = True
            elif d_tag == DT_FLAGS:
                info.dt_flags |= d_val
            elif d_tag == DT_FLAGS_1:
                info.dt_flags_1 |= d_val

    return info
