package statedir

import (
	"errors"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows has no permission bits; the access list decides instead.
const modesMatter = false

// privateAccess gives full access to this user and to the system, and stops
// the entries a parent directory would pass on. The service account shares its
// files with the administrators who manage it.
func privateAccess(inherit string) (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	other := "SY"
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		other = "BA"
	}
	return windows.SecurityDescriptorFromString(
		"D:P(A;" + inherit + ";FA;;;" + user.User.Sid.String() + ")(A;" + inherit + ";FA;;;" + other + ")")
}

func restrict(path, inherit string) error {
	descriptor, err := privateAccess(inherit)
	if err != nil {
		return err
	}
	list, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, list, nil)
}

func createPrivateDir(path string) error {
	if err := os.MkdirAll(path, privateDir); err != nil {
		return err
	}
	return restrict(path, "OICI")
}

func securePrivateFile(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return restrict(path, "")
}

func writeNewPrivate(path string, data []byte) error {
	descriptor, err := privateAccess("")
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, &attributes,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	return writeAndClose(os.NewFile(uintptr(handle), path), data)
}

// A directory cannot be flushed on Windows.
func syncDir(string) error { return nil }

func tryLock(file *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(file.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, ^uint32(0), ^uint32(0), &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
		return false, nil
	}
	return err == nil, err
}
