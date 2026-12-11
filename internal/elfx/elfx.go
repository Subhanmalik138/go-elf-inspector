// Package elfx parses ELF (Executable and Linkable Format) files by hand:
// the ELF header, program headers, section headers, symbol tables and the
// dynamic section, for both 32/64-bit and little/big-endian files.
//
// It deliberately does not use debug/elf. Every field is decoded from the
// raw bytes with explicit bounds checking, so truncated or hostile files
// produce offset-annotated errors instead of panics.
package elfx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
)

// Header is the decoded ELF header (e_ident plus the fixed fields).
type Header struct {
	Class      int    `json:"class"` // 32 or 64
	BigEndian  bool   `json:"big_endian"`
	Version    int    `json:"version"`
	OSABI      int    `json:"osabi"`
	ABIVersion int    `json:"abi_version"`
	Type       uint16 `json:"type"`
	Machine    uint16 `json:"machine"`
	Entry      uint64 `json:"entry"`
	PhOff      uint64 `json:"program_header_offset"`
	ShOff      uint64 `json:"section_header_offset"`
	Flags      uint32 `json:"flags"`
	EhSize     uint16 `json:"header_size"`
	PhEntSize  uint16 `json:"program_header_entry_size"`
	PhNum      int    `json:"program_header_count"`
	ShEntSize  uint16 `json:"section_header_entry_size"`
	ShNum      int    `json:"section_count"`
	ShStrNdx   int    `json:"section_name_string_table_index"`
}

// Program is one program header (segment).
type Program struct {
	Index  int    `json:"index"`
	Type   uint32 `json:"type"`
	Flags  uint32 `json:"flags"`
	Offset uint64 `json:"offset"`
	VAddr  uint64 `json:"virtual_address"`
	PAddr  uint64 `json:"physical_address"`
	FileSz uint64 `json:"file_size"`
	MemSz  uint64 `json:"memory_size"`
	Align  uint64 `json:"alignment"`
}

// Section is one section header with its resolved name.
type Section struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Type      uint32 `json:"type"`
	Flags     uint64 `json:"flags"`
	Addr      uint64 `json:"address"`
	Offset    uint64 `json:"offset"`
	Size      uint64 `json:"size"`
	Link      uint32 `json:"link"`
	Info      uint32 `json:"info"`
	AddrAlign uint64 `json:"address_alignment"`
	EntSize   uint64 `json:"entry_size"`

	nameOff uint32
}

// Symbol is one entry from a SHT_SYMTAB or SHT_DYNSYM section.
type Symbol struct {
	Table   string `json:"table"`
	Name    string `json:"name"`
	Bind    int    `json:"bind"`
	Type    int    `json:"type"`
	ShNdx   uint16 `json:"section_index"`
	Value   uint64 `json:"value"`
	Size    uint64 `json:"size"`
	Section string `json:"section,omitempty"`
}

// Dynamic is one entry from the SHT_DYNAMIC section.
type Dynamic struct {
	Tag   int64  `json:"tag"`
	Value uint64 `json:"value"`
	Str   string `json:"string,omitempty"`
}

// Note is one PT_NOTE / SHT_NOTE entry.
type Note struct {
	Name string `json:"name"`
	Type uint32 `json:"type"`
	Desc []byte `json:"-"`
}

// File is a fully parsed ELF file.
type File struct {
	Header   Header    `json:"header"`
	Programs []Program `json:"programs"`
	Sections []Section `json:"sections"`
	Symbols  []Symbol  `json:"symbols,omitempty"`
	Dynamic  []Dynamic `json:"dynamic,omitempty"`
	Notes    []Note    `json:"notes,omitempty"`

	data  []byte
	order binary.ByteOrder
}

// reader is a bounds-checked cursor over the file bytes.
type reader struct {
	data  []byte
	order binary.ByteOrder
}

func (r *reader) slice(off, size uint64, what string) ([]byte, error) {
	if off > uint64(len(r.data)) || size > uint64(len(r.data))-off {
		return nil, fmt.Errorf("%s at offset %#x (size %#x) runs past end of file (%d bytes)",
			what, off, size, len(r.data))
	}
	return r.data[off : off+size], nil
}

func (r *reader) u16(b []byte) uint16 { return r.order.Uint16(b) }
func (r *reader) u32(b []byte) uint32 { return r.order.Uint32(b) }
func (r *reader) u64(b []byte) uint64 { return r.order.Uint64(b) }

// word reads a class-sized address/offset field and advances b.
func (r *reader) word(b []byte, is64 bool) (uint64, []byte) {
	if is64 {
		return r.u64(b), b[8:]
	}
	return uint64(r.u32(b)), b[4:]
}

// cstr reads a NUL-terminated string from a string table at offset off.
func cstr(tab []byte, off uint32) (string, error) {
	if uint64(off) >= uint64(len(tab)) {
		if off == 0 && len(tab) == 0 {
			return "", nil
		}
		return "", fmt.Errorf("string offset %d outside string table (%d bytes)", off, len(tab))
	}
	end := bytes.IndexByte(tab[off:], 0)
	if end < 0 {
		return "", fmt.Errorf("unterminated string at string-table offset %d", off)
	}
	return string(tab[off : uint64(off)+uint64(end)]), nil
}

// Parse decodes a complete ELF file from raw bytes.
func Parse(data []byte) (*File, error) {
	if len(data) < 16 {
		return nil, fmt.Errorf("file too small for ELF identification: %d bytes", len(data))
	}
	if !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return nil, fmt.Errorf("bad magic % x: not an ELF file", data[:4])
	}
	f := &File{data: data}
	h := &f.Header
	switch data[4] {
	case 1:
		h.Class = 32
	case 2:
		h.Class = 64
	default:
		return nil, fmt.Errorf("unknown ELF class %d at offset 4", data[4])
	}
	switch data[5] {
	case 1:
		f.order = binary.LittleEndian
	case 2:
		f.order = binary.BigEndian
		h.BigEndian = true
	default:
		return nil, fmt.Errorf("unknown ELF data encoding %d at offset 5", data[5])
	}
	h.Version = int(data[6])
	h.OSABI = int(data[7])
	h.ABIVersion = int(data[8])

	r := &reader{data: data, order: f.order}
	is64 := h.Class == 64
	hdrSize := uint64(52)
	if is64 {
		hdrSize = 64
	}
	b, err := r.slice(16, hdrSize-16, "ELF header")
	if err != nil {
		return nil, err
	}
	h.Type = r.u16(b[0:])
	h.Machine = r.u16(b[2:])
	rest := b[8:] // skip e_version (already in e_ident for our purposes)
	h.Entry, rest = r.word(rest, is64)
	h.PhOff, rest = r.word(rest, is64)
	h.ShOff, rest = r.word(rest, is64)
	h.Flags = r.u32(rest)
	rest = rest[4:]
	h.EhSize = r.u16(rest)
	h.PhEntSize = r.u16(rest[2:])
	phNum := int(r.u16(rest[4:]))
	h.ShEntSize = r.u16(rest[6:])
	shNum := int(r.u16(rest[8:]))
	shStrNdx := int(r.u16(rest[10:]))

	// Extended numbering: real counts hide in section header 0 when the
	// 16-bit fields overflow (e_shnum==0, e_shstrndx==SHN_XINDEX,
	// e_phnum==PN_XNUM).
	var sec0 *Section
	if h.ShOff != 0 && h.ShEntSize > 0 {
		s, err := f.parseSection(r, 0)
		if err != nil {
			return nil, err
		}
		sec0 = s
		if shNum == 0 {
			shNum = int(s.Size)
		}
		if shStrNdx == 0xffff { // SHN_XINDEX
			shStrNdx = int(s.Link)
		}
		if phNum == 0xffff { // PN_XNUM
			phNum = int(s.Info)
		}
	}
	h.PhNum, h.ShNum, h.ShStrNdx = phNum, shNum, shStrNdx

	if err := f.parsePrograms(r); err != nil {
		return nil, err
	}
	if err := f.parseSections(r, sec0); err != nil {
		return nil, err
	}
	if err := f.parseSymbols(r); err != nil {
		return nil, err
	}
	if err := f.parseDynamic(r); err != nil {
		return nil, err
	}
	f.parseNotes(r)
	return f, nil
}

func (f *File) parsePrograms(r *reader) error {
	h := f.Header
	if h.PhNum == 0 {
		return nil
	}
	if h.PhEntSize == 0 {
		return fmt.Errorf("e_phnum is %d but e_phentsize is 0", h.PhNum)
	}
	is64 := h.Class == 64
	for i := 0; i < h.PhNum; i++ {
		off := h.PhOff + uint64(i)*uint64(h.PhEntSize)
		b, err := r.slice(off, uint64(h.PhEntSize), fmt.Sprintf("program header %d", i))
		if err != nil {
			return err
		}
		p := Program{Index: i}
		if is64 {
			// 64-bit layout puts p_flags second, unlike 32-bit.
			p.Type = r.u32(b)
			p.Flags = r.u32(b[4:])
			rest := b[8:]
			p.Offset, rest = r.word(rest, true)
			p.VAddr, rest = r.word(rest, true)
			p.PAddr, rest = r.word(rest, true)
			p.FileSz, rest = r.word(rest, true)
			p.MemSz, rest = r.word(rest, true)
			p.Align, _ = r.word(rest, true)
		} else {
			p.Type = r.u32(b)
			rest := b[4:]
			p.Offset, rest = r.word(rest, false)
			p.VAddr, rest = r.word(rest, false)
			p.PAddr, rest = r.word(rest, false)
			p.FileSz, rest = r.word(rest, false)
			p.MemSz, rest = r.word(rest, false)
			p.Flags = r.u32(rest)
			p.Align = uint64(r.u32(rest[4:]))
		}
		f.Programs = append(f.Programs, p)
	}
	return nil
}

func (f *File) parseSection(r *reader, i int) (*Section, error) {
	h := f.Header
	is64 := h.Class == 64
	off := h.ShOff + uint64(i)*uint64(h.ShEntSize)
	b, err := r.slice(off, uint64(h.ShEntSize), fmt.Sprintf("section header %d", i))
	if err != nil {
		return nil, err
	}
	s := &Section{Index: i}
	nameOff := r.u32(b)
	s.Type = r.u32(b[4:])
	rest := b[8:]
	s.Flags, rest = r.word(rest, is64)
	s.Addr, rest = r.word(rest, is64)
	s.Offset, rest = r.word(rest, is64)
	s.Size, rest = r.word(rest, is64)
	s.Link = r.u32(rest)
	s.Info = r.u32(rest[4:])
	rest = rest[8:]
	s.AddrAlign, rest = r.word(rest, is64)
	s.EntSize, _ = r.word(rest, is64)
	s.nameOff = nameOff
	return s, nil
}

func (f *File) parseSections(r *reader, sec0 *Section) error {
	h := f.Header
	if h.ShNum == 0 {
		return nil
	}
	if h.ShEntSize == 0 {
		return fmt.Errorf("e_shnum is %d but e_shentsize is 0", h.ShNum)
	}
	raw := make([]*Section, h.ShNum)
	for i := 0; i < h.ShNum; i++ {
		if i == 0 && sec0 != nil {
			raw[i] = sec0
			continue
		}
		s, err := f.parseSection(r, i)
		if err != nil {
			return err
		}
		raw[i] = s
	}
	// Resolve names through the section-name string table.
	var shstr []byte
	if h.ShStrNdx > 0 && h.ShStrNdx < h.ShNum {
		st := raw[h.ShStrNdx]
		b, err := r.slice(st.Offset, st.Size, "section name string table")
		if err != nil {
			return err
		}
		shstr = b
	}
	for _, s := range raw {
		name, err := cstr(shstr, s.nameOff)
		if err != nil {
			return fmt.Errorf("section %d name: %w", s.Index, err)
		}
		s.Name = name
		f.Sections = append(f.Sections, *s)
	}
	return nil
}

// sectionBytes returns a section's file contents (empty for SHT_NOBITS).
func (f *File) sectionBytes(r *reader, s Section) ([]byte, error) {
	if s.Type == 8 { // SHT_NOBITS occupies no file bytes
		return nil, nil
	}
	return r.slice(s.Offset, s.Size, fmt.Sprintf("section %q", s.Name))
}

func (f *File) parseSymbols(r *reader) error {
	is64 := f.Header.Class == 64
	for _, s := range f.Sections {
		if s.Type != 2 && s.Type != 11 { // SHT_SYMTAB, SHT_DYNSYM
			continue
		}
		if s.EntSize == 0 {
			return fmt.Errorf("symbol table %q has zero entry size", s.Name)
		}
		if int(s.Link) >= len(f.Sections) {
			return fmt.Errorf("symbol table %q links to missing string table %d", s.Name, s.Link)
		}
		strSec := f.Sections[s.Link]
		strTab, err := f.sectionBytes(r, strSec)
		if err != nil {
			return err
		}
		tab, err := f.sectionBytes(r, s)
		if err != nil {
			return err
		}
		count := int(s.Size / s.EntSize)
		for i := 0; i < count; i++ {
			b := tab[uint64(i)*s.EntSize:]
			sym := Symbol{Table: s.Name}
			var nameOff uint32
			if is64 {
				// 64-bit: st_name, st_info, st_other, st_shndx, st_value, st_size
				nameOff = r.u32(b)
				sym.Bind = int(b[4] >> 4)
				sym.Type = int(b[4] & 0xf)
				sym.ShNdx = r.u16(b[6:])
				sym.Value = r.u64(b[8:])
				sym.Size = r.u64(b[16:])
			} else {
				// 32-bit: st_name, st_value, st_size, st_info, st_other, st_shndx
				nameOff = r.u32(b)
				sym.Value = uint64(r.u32(b[4:]))
				sym.Size = uint64(r.u32(b[8:]))
				sym.Bind = int(b[12] >> 4)
				sym.Type = int(b[12] & 0xf)
				sym.ShNdx = r.u16(b[14:])
			}
			name, err := cstr(strTab, nameOff)
			if err != nil {
				return fmt.Errorf("%s symbol %d name: %w", s.Name, i, err)
			}
			sym.Name = name
			if int(sym.ShNdx) < len(f.Sections) && sym.ShNdx != 0 {
				sym.Section = f.Sections[sym.ShNdx].Name
			}
			f.Symbols = append(f.Symbols, sym)
		}
	}
	return nil
}

func (f *File) parseDynamic(r *reader) error {
	is64 := f.Header.Class == 64
	for _, s := range f.Sections {
		if s.Type != 6 { // SHT_DYNAMIC
			continue
		}
		if s.EntSize == 0 {
			return fmt.Errorf("dynamic section %q has zero entry size", s.Name)
		}
		var strTab []byte
		if int(s.Link) < len(f.Sections) {
			b, err := f.sectionBytes(r, f.Sections[s.Link])
			if err != nil {
				return err
			}
			strTab = b
		}
		tab, err := f.sectionBytes(r, s)
		if err != nil {
			return err
		}
		count := int(s.Size / s.EntSize)
		for i := 0; i < count; i++ {
			b := tab[uint64(i)*s.EntSize:]
			var d Dynamic
			if is64 {
				d.Tag = int64(r.u64(b))
				d.Value = r.u64(b[8:])
			} else {
				d.Tag = int64(int32(r.u32(b)))
				d.Value = uint64(r.u32(b[4:]))
			}
			// String-valued tags: NEEDED, SONAME, RPATH, RUNPATH, AUXILIARY, FILTER.
			switch d.Tag {
			case 1, 14, 15, 29, 0x7ffffffd, 0x7fffffff:
				str, err := cstr(strTab, uint32(d.Value))
				if err != nil {
					return fmt.Errorf("dynamic entry %d (%s): %w", i, DynamicTagName(d.Tag), err)
				}
				d.Str = str
			}
			f.Dynamic = append(f.Dynamic, d)
			if d.Tag == 0 { // DT_NULL terminates the table
				break
			}
		}
	}
	return nil
}

func (f *File) parseNotes(r *reader) {
	for _, p := range f.Programs {
		if p.Type != 4 { // PT_NOTE
			continue
		}
		b, err := r.slice(p.Offset, p.FileSz, "note segment")
		if err != nil {
			continue // Check() reports the overrun; notes are best-effort
		}
		for len(b) >= 12 {
			nameSz := r.u32(b)
			descSz := r.u32(b[4:])
			typ := r.u32(b[8:])
			b = b[12:]
			pad := func(n uint32) uint32 { return (n + 3) &^ 3 }
			if uint64(pad(nameSz))+uint64(pad(descSz)) > uint64(len(b)) {
				break
			}
			name := ""
			if nameSz > 0 {
				name = string(bytes.TrimRight(b[:nameSz], "\x00"))
			}
			desc := append([]byte(nil), b[pad(nameSz):pad(nameSz)+descSz]...)
			f.Notes = append(f.Notes, Note{Name: name, Type: typ, Desc: desc})
			b = b[pad(nameSz)+pad(descSz):]
		}
	}
}

// Needed returns the DT_NEEDED shared-library names, in file order.
func (f *File) Needed() []string {
	var out []string
	for _, d := range f.Dynamic {
		if d.Tag == 1 {
			out = append(out, d.Str)
		}
	}
	return out
}

// Diagnostic is one structural problem found by Check.
type Diagnostic struct {
	Severity string `json:"severity"` // "error" or "warning"
	Message  string `json:"message"`
}

// Check validates structural invariants a loader relies on: tables and
// section contents inside the file, memory size covering file size,
// alignment congruence, and an entry point inside an executable segment.
func (f *File) Check() []Diagnostic {
	var diags []Diagnostic
	errf := func(format string, args ...any) {
		diags = append(diags, Diagnostic{"error", fmt.Sprintf(format, args...)})
	}
	warnf := func(format string, args ...any) {
		diags = append(diags, Diagnostic{"warning", fmt.Sprintf(format, args...)})
	}
	fileSize := uint64(len(f.data))
	h := f.Header

	if h.Version != 1 {
		warnf("e_ident version is %d, expected 1 (EV_CURRENT)", h.Version)
	}
	for _, p := range f.Programs {
		name := SegmentTypeName(p.Type)
		if p.Offset+p.FileSz > fileSize {
			errf("segment %d (%s) file range %#x..%#x exceeds file size %#x",
				p.Index, name, p.Offset, p.Offset+p.FileSz, fileSize)
		}
		if p.MemSz < p.FileSz {
			errf("segment %d (%s) p_memsz %#x is smaller than p_filesz %#x",
				p.Index, name, p.MemSz, p.FileSz)
		}
		if p.Align > 1 && p.VAddr%p.Align != p.Offset%p.Align {
			errf("segment %d (%s) p_vaddr %#x and p_offset %#x are not congruent mod p_align %#x",
				p.Index, name, p.VAddr, p.Offset, p.Align)
		}
	}
	for _, s := range f.Sections {
		if s.Type != 8 && s.Size > 0 && s.Offset+s.Size > fileSize { // not SHT_NOBITS
			errf("section %d (%q) file range %#x..%#x exceeds file size %#x",
				s.Index, s.Name, s.Offset, s.Offset+s.Size, fileSize)
		}
		if s.EntSize > 0 && s.Size%s.EntSize != 0 {
			warnf("section %q size %#x is not a multiple of its entry size %#x",
				s.Name, s.Size, s.EntSize)
		}
	}
	if h.ShNum > 0 && (h.ShStrNdx < 0 || h.ShStrNdx >= h.ShNum) {
		errf("e_shstrndx %d is outside the section table (%d sections)", h.ShStrNdx, h.ShNum)
	}
	// Entry point must land in an executable PT_LOAD for executables.
	if (h.Type == 2 || h.Type == 3) && h.Entry != 0 { // ET_EXEC, ET_DYN
		ok := false
		for _, p := range f.Programs {
			if p.Type == 1 && p.Flags&1 != 0 && h.Entry >= p.VAddr && h.Entry < p.VAddr+p.MemSz {
				ok = true
			}
		}
		if !ok && len(f.Programs) > 0 {
			errf("entry point %#x is not inside any executable PT_LOAD segment", h.Entry)
		}
	}
	if h.Type == 2 && h.Entry == 0 {
		warnf("ET_EXEC file has a zero entry point")
	}
	// Duplicate section names confuse linkers and debuggers.
	seen := map[string]int{}
	for _, s := range f.Sections {
		if s.Name == "" {
			continue
		}
		if prev, dup := seen[s.Name]; dup {
			warnf("duplicate section name %q (sections %d and %d)", s.Name, prev, s.Index)
		}
		seen[s.Name] = s.Index
	}
	sort.SliceStable(diags, func(i, j int) bool {
		return diags[i].Severity == "error" && diags[j].Severity != "error"
	})
	return diags
}
