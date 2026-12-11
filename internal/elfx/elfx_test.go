package elfx

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// buildELF64 assembles a small but complete ELF64 little-endian executable:
// PT_LOAD + PT_DYNAMIC + PT_NOTE segments and .text/.dynsym/.dynstr/
// .dynamic/.shstrtab sections, so tests exercise every table parser.
func buildELF64(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	dynstr := []byte("\x00libc.so.6\x00libx.so\x00/opt/lib\x00main\x00printf\x00")
	offLibc := uint32(bytes.Index(dynstr, []byte("libc.so.6")))
	offSoname := uint32(bytes.Index(dynstr, []byte("libx.so")))
	offRunpath := uint32(bytes.Index(dynstr, []byte("/opt/lib")))
	offMain := uint32(bytes.Index(dynstr, []byte("main")))
	offPrintf := uint32(bytes.Index(dynstr, []byte("printf")))

	// Dynamic entries: NEEDED, SONAME, RUNPATH, FLAGS_1, NULL.
	var dyn bytes.Buffer
	for _, e := range [][2]uint64{
		{1, uint64(offLibc)}, {14, uint64(offSoname)}, {29, uint64(offRunpath)},
		{0x6ffffffb, 0x1}, {0, 0},
	} {
		binary.Write(&dyn, le, int64(e[0]))
		binary.Write(&dyn, le, e[1])
	}
	// Symbols: null, main (defined FUNC), printf (undefined FUNC).
	var syms bytes.Buffer
	writeSym := func(name uint32, info byte, shndx uint16, value, size uint64) {
		binary.Write(&syms, le, name)
		syms.WriteByte(info)
		syms.WriteByte(0)
		binary.Write(&syms, le, shndx)
		binary.Write(&syms, le, value)
		binary.Write(&syms, le, size)
	}
	writeSym(0, 0, 0, 0, 0)
	writeSym(offMain, 0x12, 1, 0x401000, 16) // GLOBAL FUNC in .text
	writeSym(offPrintf, 0x12, 0, 0, 0)       // GLOBAL FUNC, undefined

	shstr := []byte("\x00.text\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00")
	nameOff := func(s string) uint32 { return uint32(bytes.Index(shstr, []byte(s))) }
	text := []byte{0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3}
	// PT_NOTE payload: name "GNU\0", desc = 4-byte build-id-ish blob, type 3.
	var note bytes.Buffer
	binary.Write(&note, le, uint32(4))
	binary.Write(&note, le, uint32(4))
	binary.Write(&note, le, uint32(3))
	note.WriteString("GNU\x00")
	note.Write([]byte{0xde, 0xad, 0xbe, 0xef})

	const ehdrSize, phdrSize, shdrSize = 64, 56, 64
	phNum, shNum := 3, 6
	off := ehdrSize + phNum*phdrSize
	textOff := off
	off += len(text)
	dynsymOff := off
	off += syms.Len()
	dynstrOff := off
	off += len(dynstr)
	dynOff := off
	off += dyn.Len()
	noteOff := off
	off += note.Len()
	shstrOff := off
	off += len(shstr)
	shOff := off
	total := shOff + shNum*shdrSize

	buf := make([]byte, total)
	copy(buf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 3, 0})
	le.PutUint16(buf[16:], 2)  // ET_EXEC
	le.PutUint16(buf[18:], 62) // x86-64
	le.PutUint32(buf[20:], 1)
	le.PutUint64(buf[24:], 0x401000) // entry, inside the PT_LOAD below
	le.PutUint64(buf[32:], ehdrSize) // phoff
	le.PutUint64(buf[40:], uint64(shOff))
	le.PutUint16(buf[52:], ehdrSize)
	le.PutUint16(buf[54:], phdrSize)
	le.PutUint16(buf[56:], uint16(phNum))
	le.PutUint16(buf[58:], shdrSize)
	le.PutUint16(buf[60:], uint16(shNum))
	le.PutUint16(buf[62:], 5) // shstrndx

	phdr := func(i int, typ, flags uint32, offset, vaddr, filesz, memsz, align uint64) {
		b := buf[ehdrSize+i*phdrSize:]
		le.PutUint32(b, typ)
		le.PutUint32(b[4:], flags)
		le.PutUint64(b[8:], offset)
		le.PutUint64(b[16:], vaddr)
		le.PutUint64(b[24:], vaddr)
		le.PutUint64(b[32:], filesz)
		le.PutUint64(b[40:], memsz)
		le.PutUint64(b[48:], align)
	}
	phdr(0, 1, 5, 0, 0x400000, uint64(total), 0x2000, 0x1000) // PT_LOAD r-x
	phdr(1, 2, 6, uint64(dynOff), 0x400000+uint64(dynOff), uint64(dyn.Len()), uint64(dyn.Len()), 8)
	phdr(2, 4, 4, uint64(noteOff), 0x400000+uint64(noteOff), uint64(note.Len()), uint64(note.Len()), 4)

	copy(buf[textOff:], text)
	copy(buf[dynsymOff:], syms.Bytes())
	copy(buf[dynstrOff:], dynstr)
	copy(buf[dynOff:], dyn.Bytes())
	copy(buf[noteOff:], note.Bytes())
	copy(buf[shstrOff:], shstr)

	shdr := func(i int, name string, typ uint32, flags, addr, offset, size uint64, link, info uint32, align, entsize uint64) {
		b := buf[shOff+i*shdrSize:]
		if name != "" {
			le.PutUint32(b, nameOff(name))
		}
		le.PutUint32(b[4:], typ)
		le.PutUint64(b[8:], flags)
		le.PutUint64(b[16:], addr)
		le.PutUint64(b[24:], offset)
		le.PutUint64(b[32:], size)
		le.PutUint32(b[40:], link)
		le.PutUint32(b[44:], info)
		le.PutUint64(b[48:], align)
		le.PutUint64(b[56:], entsize)
	}
	shdr(1, ".text", 1, 0x6, 0x401000, uint64(textOff), uint64(len(text)), 0, 0, 16, 0)
	shdr(2, ".dynsym", 11, 0x2, 0x400000+uint64(dynsymOff), uint64(dynsymOff), uint64(syms.Len()), 3, 1, 8, 24)
	shdr(3, ".dynstr", 3, 0x2, 0x400000+uint64(dynstrOff), uint64(dynstrOff), uint64(len(dynstr)), 0, 0, 1, 0)
	shdr(4, ".dynamic", 6, 0x3, 0x400000+uint64(dynOff), uint64(dynOff), uint64(dyn.Len()), 3, 0, 8, 16)
	shdr(5, ".shstrtab", 3, 0, 0, uint64(shstrOff), uint64(len(shstr)), 0, 0, 1, 0)
	return buf
}

func TestParseELF64(t *testing.T) {
	f, err := Parse(buildELF64(t))
	if err != nil {
		t.Fatal(err)
	}
	h := f.Header
	if h.Class != 64 || h.BigEndian || h.Type != 2 || h.Machine != 62 || h.Entry != 0x401000 {
		t.Errorf("header = %+v", h)
	}
	if len(f.Programs) != 3 || len(f.Sections) != 6 {
		t.Fatalf("programs=%d sections=%d", len(f.Programs), len(f.Sections))
	}
	if f.Sections[1].Name != ".text" || f.Sections[4].Name != ".dynamic" {
		t.Errorf("section names: %q %q", f.Sections[1].Name, f.Sections[4].Name)
	}
	if got := SegmentFlags(f.Programs[0].Flags); got != "r-x" {
		t.Errorf("segment flags = %q", got)
	}
	if got := SectionFlags(f.Sections[1].Flags); got != "AX" {
		t.Errorf("section flags = %q", got)
	}
}

func TestSymbolsAndDynamic(t *testing.T) {
	f, err := Parse(buildELF64(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Symbols) != 3 {
		t.Fatalf("symbols = %d", len(f.Symbols))
	}
	main := f.Symbols[1]
	if main.Name != "main" || main.Bind != 1 || main.Type != 2 || main.Section != ".text" || main.Size != 16 {
		t.Errorf("main symbol = %+v", main)
	}
	if f.Symbols[2].Name != "printf" || f.Symbols[2].ShNdx != 0 {
		t.Errorf("printf symbol = %+v", f.Symbols[2])
	}
	if got := f.Needed(); len(got) != 1 || got[0] != "libc.so.6" {
		t.Errorf("needed = %v", got)
	}
	var soname, runpath string
	for _, d := range f.Dynamic {
		switch DynamicTagName(d.Tag) {
		case "DT_SONAME":
			soname = d.Str
		case "DT_RUNPATH":
			runpath = d.Str
		}
	}
	if soname != "libx.so" || runpath != "/opt/lib" {
		t.Errorf("soname=%q runpath=%q", soname, runpath)
	}
	if len(f.Notes) != 1 || f.Notes[0].Name != "GNU" || f.Notes[0].Type != 3 {
		t.Errorf("notes = %+v", f.Notes)
	}
}

func TestCheckCleanAndDirty(t *testing.T) {
	data := buildELF64(t)
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if diags := f.Check(); len(diags) != 0 {
		t.Errorf("clean file diagnostics: %v", diags)
	}
	// Move the entry point outside every executable segment.
	binary.LittleEndian.PutUint64(data[24:], 0xdead0000)
	f, err = Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range f.Check() {
		if d.Severity == "error" && strings.Contains(d.Message, "entry point") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected entry-point error, got %v", f.Check())
	}
}

func TestParseELF32BigEndian(t *testing.T) {
	be := binary.BigEndian
	buf := make([]byte, 52)
	copy(buf, []byte{0x7f, 'E', 'L', 'F', 1, 2, 1, 0, 0}) // 32-bit, BE, System V
	be.PutUint16(buf[16:], 1)                             // ET_REL
	be.PutUint16(buf[18:], 40)                            // ARM
	be.PutUint32(buf[20:], 1)
	be.PutUint16(buf[40:], 52) // ehsize
	f, err := Parse(buf)
	if err != nil {
		t.Fatal(err)
	}
	if f.Header.Class != 32 || !f.Header.BigEndian || MachineName(f.Header.Machine) != "ARM" {
		t.Errorf("header = %+v", f.Header)
	}
	if len(f.Sections) != 0 || len(f.Programs) != 0 {
		t.Errorf("expected no tables, got %d/%d", len(f.Sections), len(f.Programs))
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string][]byte{
		"empty":      {},
		"bad magic":  []byte("NOPE...................."),
		"bad class":  {0x7f, 'E', 'L', 'F', 9, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"bad endian": {0x7f, 'E', 'L', 'F', 2, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"truncated":  buildELF64(t)[:40],
	}
	for name, data := range cases {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Corrupt the section table offset to point past EOF.
	data := buildELF64(t)
	binary.LittleEndian.PutUint64(data[40:], 0xffffff)
	if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "past end of file") {
		t.Errorf("section offset past EOF: err = %v", err)
	}
}

func TestNames(t *testing.T) {
	if TypeName(3) != "ET_DYN" || MachineName(243) != "RISC-V" || OSABIName(3) != "Linux" {
		t.Error("basic name lookups failed")
	}
	if SegmentTypeName(0x6474e551) != "PT_GNU_STACK" {
		t.Error("GNU segment name failed")
	}
	if SectionTypeName(11) != "SHT_DYNSYM" || DynamicTagName(1) != "DT_NEEDED" {
		t.Error("section/dynamic names failed")
	}
	if SymbolBindName(2) != "WEAK" || SymbolTypeName(2) != "FUNC" {
		t.Error("symbol names failed")
	}
	if got := MachineName(9999); !strings.Contains(got, "9999") && !strings.Contains(got, "270f") {
		t.Errorf("unknown machine = %q", got)
	}
}

// The test binary itself is a real ELF on Linux; parsing it end to end is
// the strongest regression check available without fixture files.
func TestParseOwnBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Skip(err)
	}
	if len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		t.Skip("test binary is not ELF on this platform")
	}
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sections) == 0 || len(f.Programs) == 0 {
		t.Errorf("own binary: %d sections, %d programs", len(f.Sections), len(f.Programs))
	}
	for _, d := range f.Check() {
		if d.Severity == "error" {
			t.Errorf("own binary check error: %s", d.Message)
		}
	}
}
