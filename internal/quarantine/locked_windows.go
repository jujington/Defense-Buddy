package quarantine

import (
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

type locked struct {
	h    windows.Handle
	f    *os.File
	size int64
}

// openLocked opens path for reading and deleting, shared with no one, without
// following a link at the end, and checks its real location is path.
func openLocked(path string) (*locked, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.DELETE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, ErrRedirected
	}
	if final, err := finalPath(h); err != nil || !samePath(final, longPath(abs)) {
		windows.CloseHandle(h)
		return nil, ErrRedirected
	}
	return &locked{h: h, f: os.NewFile(uintptr(h), abs), size: int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)}, nil
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func (l *locked) Size() int64 { return l.size }

func (l *locked) ReadAll(max int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(l.f, max+1))
}

// Delete marks the open file for deletion: it goes when the handle closes,
// and it's this file, whatever its path now points at.
func (l *locked) Delete() error {
	del := struct{ DeleteFile uint8 }{1}
	return windows.SetFileInformationByHandle(l.h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), uint32(unsafe.Sizeof(del)))
}

func (l *locked) Close() error { return l.f.Close() }

// checkCreated verifies a file ABA just created is where it was meant to be
// (no junction in its folder path sent the write somewhere else).
func checkCreated(f *os.File, want string) error {
	final, err := finalPath(windows.Handle(f.Fd()))
	if err != nil {
		return err
	}
	if !samePath(final, longPath(want)) {
		return ErrRedirected
	}
	return nil
}

// longPath expands 8.3 short names (C:\Users\RUNNER~1) to the long ones the
// real path has. It doesn't follow junctions or links: a path through one
// still doesn't match.
func longPath(p string) string {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	return windows.UTF16ToString(buf[:n])
}

// createNew creates a file that must not exist yet, with the right to
// delete it through its handle (discardCreated needs that: os.OpenFile
// doesn't ask for it, and the delete would silently fail, leaving an empty
// file wherever a junction pointed).
func createNew(path string, _ os.FileMode) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// discardCreated deletes a file ABA just created, through its handle.
func discardCreated(f *os.File, _ string) {
	del := struct{ DeleteFile uint8 }{1}
	windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), uint32(unsafe.Sizeof(del)))
	f.Close()
}
