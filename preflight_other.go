//go:build !unix

package main

import (
	"errors"
	"os"
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, errors.New("refusing symlink or non-regular file")
	}
	return os.Open(path)
}
