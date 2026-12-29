//go:build !unix

package detectvalidate

import "io/fs"

// fileOwner cannot read an owner here, so the compiler's file system check fails closed.
func fileOwner(fs.FileInfo) (int, bool) { return 0, false }
