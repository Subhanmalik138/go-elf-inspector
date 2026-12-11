package elfx

import "fmt"

func lookup(m map[uint32]string, v uint32, prefix string) string {
	if s, ok := m[v]; ok {
		return s
	}
	return fmt.Sprintf("%s(%#x)", prefix, v)
}

// TypeName names an e_type value.
func TypeName(t uint16) string {
	return lookup(map[uint32]string{
		0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE",
	}, uint32(t), "ET")
}

// MachineName names an e_machine value.
func MachineName(m uint16) string {
	return lookup(map[uint32]string{
		0: "None", 2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC",
		21: "PowerPC64", 40: "ARM", 42: "SuperH", 50: "IA-64",
		62: "x86-64", 75: "VAX", 88: "Renesas H8/300", 164: "Qualcomm DSP6",
		165: "8051", 175: "STMicroelectronics STxP7x", 183: "AArch64",
		188: "Tilera TILEPro", 191: "Xilinx MicroBlaze", 195: "ARCv2",
		243: "RISC-V", 247: "Berkeley Packet Filter", 252: "CSKY",
	}, uint32(m), "machine")
}

// OSABIName names an EI_OSABI value.
func OSABIName(v int) string {
	return lookup(map[uint32]string{
		0: "System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux", 6: "Solaris",
		7: "AIX", 8: "IRIX", 9: "FreeBSD", 10: "Tru64", 12: "OpenBSD",
		64: "ARM EABI", 97: "ARM", 255: "Standalone",
	}, uint32(v), "osabi")
}

// SegmentTypeName names a p_type value.
func SegmentTypeName(t uint32) string {
	return lookup(map[uint32]string{
		0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
		4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
		0x6474e550: "PT_GNU_EH_FRAME", 0x6474e551: "PT_GNU_STACK",
		0x6474e552: "PT_GNU_RELRO", 0x6474e553: "PT_GNU_PROPERTY",
		0x6474e554: "PT_GNU_SFRAME", 0x6ffffffa: "PT_SUNWBSS",
		0x6ffffffb: "PT_SUNWSTACK",
	}, t, "PT")
}

// SectionTypeName names an sh_type value.
func SectionTypeName(t uint32) string {
	return lookup(map[uint32]string{
		0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB", 3: "SHT_STRTAB",
		4: "SHT_RELA", 5: "SHT_HASH", 6: "SHT_DYNAMIC", 7: "SHT_NOTE",
		8: "SHT_NOBITS", 9: "SHT_REL", 10: "SHT_SHLIB", 11: "SHT_DYNSYM",
		14: "SHT_INIT_ARRAY", 15: "SHT_FINI_ARRAY", 16: "SHT_PREINIT_ARRAY",
		17: "SHT_GROUP", 18: "SHT_SYMTAB_SHNDX", 19: "SHT_NUM",
		0x6ffffff6: "SHT_GNU_HASH", 0x6ffffffd: "SHT_GNU_VERSYM",
		0x6ffffffe: "SHT_GNU_VERNEED", 0x6fffffff: "SHT_GNU_VERDEF",
		0x6ffffff0: "SHT_GNU_ATTRIBUTES",
	}, t, "SHT")
}

// DynamicTagName names a d_tag value.
func DynamicTagName(t int64) string {
	names := map[int64]string{
		0: "DT_NULL", 1: "DT_NEEDED", 2: "DT_PLTRELSZ", 3: "DT_PLTGOT",
		4: "DT_HASH", 5: "DT_STRTAB", 6: "DT_SYMTAB", 7: "DT_RELA",
		8: "DT_RELASZ", 9: "DT_RELAENT", 10: "DT_STRSZ", 11: "DT_SYMENT",
		12: "DT_INIT", 13: "DT_FINI", 14: "DT_SONAME", 15: "DT_RPATH",
		16: "DT_SYMBOLIC", 17: "DT_REL", 18: "DT_RELSZ", 19: "DT_RELENT",
		20: "DT_PLTREL", 21: "DT_DEBUG", 22: "DT_TEXTREL", 23: "DT_JMPREL",
		24: "DT_BIND_NOW", 25: "DT_INIT_ARRAY", 26: "DT_FINI_ARRAY",
		27: "DT_INIT_ARRAYSZ", 28: "DT_FINI_ARRAYSZ", 29: "DT_RUNPATH",
		30: "DT_FLAGS", 32: "DT_PREINIT_ARRAY", 33: "DT_PREINIT_ARRAYSZ",
		34: "DT_SYMTAB_SHNDX", 0x6ffffdf8: "DT_GNU_HASH",
		0x6ffffef5: "DT_GNU_XHASH", 0x6ffffff0: "DT_VERSYM",
		0x6ffffffc: "DT_VERDEF", 0x6ffffffd: "DT_VERDEFNUM",
		0x6ffffffe: "DT_VERNEED", 0x6fffffff: "DT_VERNEEDNUM",
		0x6ffffffb: "DT_FLAGS_1", 0x7ffffffd: "DT_AUXILIARY",
		0x7fffffff: "DT_FILTER",
	}
	if s, ok := names[t]; ok {
		return s
	}
	return fmt.Sprintf("DT(%#x)", t)
}

// SymbolBindName names an st_info binding.
func SymbolBindName(b int) string {
	return lookup(map[uint32]string{
		0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE",
	}, uint32(b), "bind")
}

// SymbolTypeName names an st_info type.
func SymbolTypeName(t int) string {
	return lookup(map[uint32]string{
		0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
		5: "COMMON", 6: "TLS", 7: "NUM", 10: "GNU_IFUNC",
	}, uint32(t), "type")
}

// SegmentFlags renders p_flags as an rwx string.
func SegmentFlags(f uint32) string {
	b := []byte("---")
	if f&4 != 0 {
		b[0] = 'r'
	}
	if f&2 != 0 {
		b[1] = 'w'
	}
	if f&1 != 0 {
		b[2] = 'x'
	}
	return string(b)
}

// SectionFlags renders sh_flags as the readelf-style letter string.
func SectionFlags(f uint64) string {
	letters := []struct {
		bit uint64
		ch  byte
	}{
		{0x1, 'W'}, {0x2, 'A'}, {0x4, 'X'}, {0x10, 'M'}, {0x20, 'S'},
		{0x40, 'I'}, {0x80, 'L'}, {0x100, 'O'}, {0x200, 'G'}, {0x400, 'T'},
		{0x800, 'C'}, {0x8000000, 'x'}, {0x4000000, 'o'}, {0x2000000, 'p'},
	}
	out := make([]byte, 0, len(letters))
	for _, l := range letters {
		if f&l.bit != 0 {
			out = append(out, l.ch)
		}
	}
	return string(out)
}
