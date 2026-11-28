//go:build !windows

package service

// defenderLine: Microsoft Defender is Windows only.
func (s *server) defenderLine(func(name string, ok bool, detail string)) {}
