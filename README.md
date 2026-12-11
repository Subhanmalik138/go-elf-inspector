# ElfLens — ELF Binary Inspector CLI

A zero-dependency Go tool that parses ELF binaries by hand — header, program
headers (segments), section headers, symbol tables, the dynamic section and
notes — for 32/64-bit and little/big-endian files. Think of it as a small,
scriptable `readelf` whose `check` command can gate a CI pipeline.

## Why

"Why won't this binary run on the server?" usually comes down to ELF facts:
wrong architecture, a missing `DT_NEEDED` library, a non-executable stack
segment, an entry point outside the loadable code. ElfLens answers those
questions from the raw bytes, without shelling out to binutils — handy in
minimal containers and on machines where the target architecture differs
from the host.

## Usage

```sh
go build -o elflens ./cmd/elflens

./elflens info     /bin/ls
./elflens sections /bin/ls
./elflens programs /bin/ls
./elflens symbols  ./myprogram
./elflens dynamic  /usr/lib/libc.so.6
./elflens check    ./myprogram   # structural validation, CI-friendly
cat ./myprogram | ./elflens info - --json
```

Every command accepts `--json`. Exit codes: `0` ok, `1` `check` found
structural errors, `2` usage or parse failure.

Example `info` output:

```
File:        /bin/ls (138216 bytes)
Class:       ELF64 (little endian)
OS/ABI:      System V (ABI version 0)
Type:        ET_DYN
Machine:     x86-64
Entry point: 0x6aa0
Segments:    13
Sections:    31
Symbols:     92
Needed:      libselinux.so.1, libc.so.6
```

## What `check` validates

- Program/section file ranges stay inside the file.
- `p_memsz` covers `p_filesz`; `p_vaddr`/`p_offset` congruence modulo
  `p_align` (the invariant `mmap` relies on).
- The entry point lands inside an executable `PT_LOAD` segment.
- `e_shstrndx` is in range, section sizes are entry-size multiples,
  and section names are not duplicated.

## Design decisions

- **Hand-rolled parser, not `debug/elf`.** The point of the project is the
  format itself: class-dependent field widths, the different 32/64-bit
  layouts of program headers and symbols, extended numbering
  (`e_shnum == 0`, `SHN_XINDEX`, `PN_XNUM` hiding real counts in section
  header 0), and string tables reached through `sh_link`.
- **Bounds-checked everywhere.** Every table read goes through a cursor
  that reports the offset and size that ran past EOF, so truncated or
  hostile files produce errors, never panics.
- **Notes are best-effort, tables are strict.** A malformed `PT_NOTE`
  segment is skipped (and reported by `check` as an overrun); a malformed
  symbol or dynamic table fails the parse, because callers act on it.
- **No dependencies.** Standard library only; one static binary.

## Tests

```sh
go test ./...
go vet ./...
```

Tests build a complete synthetic ELF64 executable byte by byte (segments,
`.dynsym`, `.dynamic`, a GNU note) and assert on every table, cover a
32-bit big-endian header, corrupt inputs, the `check` diagnostics, and —
on Linux — parse the test binary itself end to end.

## Tech stack

Go 1.23, standard library only.
