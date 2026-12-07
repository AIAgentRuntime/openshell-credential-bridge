//go:build linux

package mountedfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var openat2 = unix.Openat2

func openRoot(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openMappedFile(root *os.File, rootPath, path string) (*os.File, error) {
	rootFD := int(root.Fd())
	relative, err := filepath.Rel(rootPath, path)
	if err != nil {
		return nil, err
	}
	fd, err := openat2(rootFD, relative, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err == nil {
		return os.NewFile(uintptr(fd), path), nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.EPERM) {
		return nil, err
	}
	return openRelativeNoSymlinks(rootFD, relative, path)
}

func openRelativeNoSymlinks(rootFD int, relative, path string) (*os.File, error) {
	parts := strings.Split(filepath.ToSlash(relative), "/")
	current := rootFD
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			if current != rootFD {
				_ = unix.Close(current)
			}
			return nil, unix.EINVAL
		}
		flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if index < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		fd, err := unix.Openat(current, part, flags, 0)
		if current != rootFD {
			_ = unix.Close(current)
		}
		if err != nil {
			return nil, err
		}
		if index == len(parts)-1 {
			return os.NewFile(uintptr(fd), path), nil
		}
		current = fd
	}
	return nil, unix.EINVAL
}
