package main

import "syscall"

// diskUsed is how full the file system of dir is, in percent, as df counts it (root's reserve excluded).
func diskUsed(dir string) (int, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	used, avail := st.Blocks-st.Bfree, st.Bavail
	if used+avail == 0 {
		return 0, false
	}
	return int((used*100 + used + avail - 1) / (used + avail)), true // rounded up, like df
}
