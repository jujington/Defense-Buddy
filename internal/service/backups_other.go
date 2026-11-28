//go:build !windows

package service

// The backup guard watches for Windows commands: Windows only.
func (s *server) startBackupGuard(bool)                                       {}
func (s *server) backupGuardHealth(func(name string, ok bool, detail string)) {}
