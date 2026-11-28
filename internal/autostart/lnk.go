package autostart

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// Shortcut is what a .lnk file starts: its target and the arguments it
// passes. A startup shortcut that runs `powershell.exe` is only telling in
// its arguments, which is why both are read.
type Shortcut struct {
	Target string
	Args   string
}

// ReadShortcut parses a shell link (.lnk) file's bytes. It returns ok false
// for anything that isn't one; it never trusts the sizes inside the file.
func ReadShortcut(b []byte) (Shortcut, bool) {
	le := binary.LittleEndian
	if len(b) < 0x4C || le.Uint32(b) != 0x4C {
		return Shortcut{}, false
	}
	flags := le.Uint32(b[20:])
	const (
		hasIDList   = 1 << 0
		hasLinkInfo = 1 << 1
		hasName     = 1 << 2
		hasRelPath  = 1 << 3
		hasWorkDir  = 1 << 4
		hasArgs     = 1 << 5
		hasIcon     = 1 << 6
		isUnicode   = 1 << 7
	)
	off := 0x4C
	if flags&hasIDList != 0 {
		if len(b) < off+2 {
			return Shortcut{}, false
		}
		off += 2 + int(le.Uint16(b[off:]))
	}
	var s Shortcut
	if flags&hasLinkInfo != 0 {
		if len(b) < off+4 {
			return Shortcut{}, false
		}
		size := int(le.Uint32(b[off:]))
		if size < 28 || off+size > len(b) {
			return Shortcut{}, false
		}
		s.Target = linkInfoPath(b[off : off+size])
		off += size
	}
	// StringData: each a 2-byte character count, then the characters.
	read := func() (string, bool) {
		if len(b) < off+2 {
			return "", false
		}
		n := int(le.Uint16(b[off:]))
		off += 2
		if flags&isUnicode != 0 {
			if len(b) < off+2*n {
				return "", false
			}
			u := make([]uint16, n)
			for i := range u {
				u[i] = le.Uint16(b[off+2*i:])
			}
			off += 2 * n
			return string(utf16.Decode(u)), true
		}
		if len(b) < off+n {
			return "", false
		}
		v := string(b[off : off+n])
		off += n
		return v, true
	}
	var rel string
	for _, f := range []uint32{hasName, hasRelPath, hasWorkDir, hasArgs, hasIcon} {
		if flags&f == 0 {
			continue
		}
		v, ok := read()
		if !ok {
			break
		}
		switch f {
		case hasRelPath:
			rel = v
		case hasArgs:
			s.Args = v
		}
	}
	if s.Target == "" {
		s.Target = rel
	}
	return s, s.Target != "" || s.Args != ""
}

// linkInfoPath reads the local path out of a LinkInfo structure.
func linkInfoPath(li []byte) string {
	le := binary.LittleEndian
	hdr := le.Uint32(li[4:])
	if le.Uint32(li[8:])&1 == 0 { // VolumeIDAndLocalBasePath
		return ""
	}
	baseOff, suffixOff := int(le.Uint32(li[16:])), int(le.Uint32(li[24:]))
	if hdr >= 0x24 && len(li) >= 36 {
		if u := int(le.Uint32(li[28:])); u > 0 && u < len(li) {
			p := u16z(li[u:])
			if us := int(le.Uint32(li[32:])); us > 0 && us < len(li) {
				p = join(p, u16z(li[us:]))
			}
			return p
		}
	}
	if baseOff <= 0 || baseOff >= len(li) {
		return ""
	}
	p := cz(li[baseOff:])
	if suffixOff > 0 && suffixOff < len(li) {
		p = join(p, cz(li[suffixOff:]))
	}
	return p
}

func join(base, suffix string) string {
	if suffix == "" {
		return base
	}
	if strings.HasSuffix(base, `\`) {
		return base + suffix
	}
	return base + `\` + suffix
}

func cz(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func u16z(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}
