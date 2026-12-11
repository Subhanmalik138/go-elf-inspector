// Command elflens inspects ELF binaries: header, segments, sections,
// symbols and dynamic dependencies, with a structural check for CI.
//
// Usage:
//
//	elflens <info|sections|programs|symbols|dynamic|check> [--json] <file|->
//
// Exit codes: 0 ok, 1 check found errors, 2 usage or parse failure.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/Subhanmalik138/go-elf-inspector/internal/elfx"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	var positional []string
	for _, a := range args {
		switch a {
		case "--json":
			jsonOut = true
		case "-h", "--help":
			fmt.Fprintln(stdout, "usage: elflens <info|sections|programs|symbols|dynamic|check> [--json] <file|->")
			return 0
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) != 2 {
		fmt.Fprintln(stderr, "usage: elflens <info|sections|programs|symbols|dynamic|check> [--json] <file|->")
		return 2
	}
	cmd, path := positional[0], positional[1]
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		fmt.Fprintln(stderr, "elflens:", err)
		return 2
	}
	f, err := elfx.Parse(data)
	if err != nil {
		fmt.Fprintln(stderr, "elflens:", err)
		return 2
	}
	switch cmd {
	case "info":
		return emit(stdout, jsonOut, infoJSON(f), func() { printInfo(stdout, f, path, len(data)) })
	case "sections":
		return emit(stdout, jsonOut, f.Sections, func() { printSections(stdout, f) })
	case "programs":
		return emit(stdout, jsonOut, f.Programs, func() { printPrograms(stdout, f) })
	case "symbols":
		return emit(stdout, jsonOut, f.Symbols, func() { printSymbols(stdout, f) })
	case "dynamic":
		return emit(stdout, jsonOut, f.Dynamic, func() { printDynamic(stdout, f) })
	case "check":
		diags := f.Check()
		code := 0
		for _, d := range diags {
			if d.Severity == "error" {
				code = 1
			}
		}
		emit(stdout, jsonOut, diags, func() {
			if len(diags) == 0 {
				fmt.Fprintln(stdout, "ok: no structural problems found")
			}
			for _, d := range diags {
				fmt.Fprintf(stdout, "%s: %s\n", d.Severity, d.Message)
			}
		})
		return code
	default:
		fmt.Fprintf(stderr, "elflens: unknown command %q\n", cmd)
		return 2
	}
}

func emit(w io.Writer, jsonOut bool, v any, text func()) int {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			fmt.Fprintln(w, "elflens:", err)
			return 2
		}
		return 0
	}
	text()
	return 0
}

func infoJSON(f *elfx.File) map[string]any {
	h := f.Header
	return map[string]any{
		"header":        h,
		"type_name":     elfx.TypeName(h.Type),
		"machine_name":  elfx.MachineName(h.Machine),
		"osabi_name":    elfx.OSABIName(h.OSABI),
		"needed":        f.Needed(),
		"section_count": len(f.Sections),
		"segment_count": len(f.Programs),
		"symbol_count":  len(f.Symbols),
	}
}

func printInfo(w io.Writer, f *elfx.File, path string, size int) {
	h := f.Header
	endian := "little endian"
	if h.BigEndian {
		endian = "big endian"
	}
	fmt.Fprintf(w, "File:        %s (%d bytes)\n", path, size)
	fmt.Fprintf(w, "Class:       ELF%d (%s)\n", h.Class, endian)
	fmt.Fprintf(w, "OS/ABI:      %s (ABI version %d)\n", elfx.OSABIName(h.OSABI), h.ABIVersion)
	fmt.Fprintf(w, "Type:        %s\n", elfx.TypeName(h.Type))
	fmt.Fprintf(w, "Machine:     %s\n", elfx.MachineName(h.Machine))
	fmt.Fprintf(w, "Entry point: %#x\n", h.Entry)
	fmt.Fprintf(w, "Segments:    %d\n", len(f.Programs))
	fmt.Fprintf(w, "Sections:    %d\n", len(f.Sections))
	fmt.Fprintf(w, "Symbols:     %d\n", len(f.Symbols))
	if needed := f.Needed(); len(needed) > 0 {
		fmt.Fprintf(w, "Needed:      %s\n", strings.Join(needed, ", "))
	}
	for _, n := range f.Notes {
		fmt.Fprintf(w, "Note:        %s type %#x (%d bytes)\n", n.Name, n.Type, len(n.Desc))
	}
}

func printSections(w io.Writer, f *elfx.File) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "IDX\tNAME\tTYPE\tFLAGS\tADDRESS\tOFFSET\tSIZE")
	for _, s := range f.Sections {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%#x\t%#x\t%#x\n",
			s.Index, s.Name, elfx.SectionTypeName(s.Type), elfx.SectionFlags(s.Flags),
			s.Addr, s.Offset, s.Size)
	}
	tw.Flush()
}

func printPrograms(w io.Writer, f *elfx.File) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "IDX\tTYPE\tFLAGS\tOFFSET\tVADDR\tFILESZ\tMEMSZ\tALIGN")
	for _, p := range f.Programs {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%#x\t%#x\t%#x\t%#x\t%#x\n",
			p.Index, elfx.SegmentTypeName(p.Type), elfx.SegmentFlags(p.Flags),
			p.Offset, p.VAddr, p.FileSz, p.MemSz, p.Align)
	}
	tw.Flush()
}

func printSymbols(w io.Writer, f *elfx.File) {
	syms := append([]elfx.Symbol(nil), f.Symbols...)
	sort.SliceStable(syms, func(i, j int) bool { return syms[i].Value < syms[j].Value })
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VALUE\tSIZE\tBIND\tTYPE\tSECTION\tNAME")
	for _, s := range syms {
		if s.Name == "" {
			continue
		}
		fmt.Fprintf(tw, "%#x\t%d\t%s\t%s\t%s\t%s\n",
			s.Value, s.Size, elfx.SymbolBindName(s.Bind), elfx.SymbolTypeName(s.Type),
			s.Section, s.Name)
	}
	tw.Flush()
}

func printDynamic(w io.Writer, f *elfx.File) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TAG\tVALUE")
	for _, d := range f.Dynamic {
		val := fmt.Sprintf("%#x", d.Value)
		if d.Str != "" {
			val = d.Str
		}
		fmt.Fprintf(tw, "%s\t%s\n", elfx.DynamicTagName(d.Tag), val)
	}
	tw.Flush()
}
