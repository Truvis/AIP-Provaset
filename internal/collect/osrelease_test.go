package collect

import "testing"

// AlmaLinux Kitten has the id of AlmaLinux 10 and packages of CentOS Stream. The
// rows of AlmaLinux 10 would call most of them repaired by their numbers.
func TestAPreviewIsNoReleaseOfItsDistribution(t *testing.T) {
	os, _ := parseOSRelease([]byte("NAME=\"AlmaLinux Kitten\"\nVERSION=\"10 (Lion Cub)\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10\"\nPRETTY_NAME=\"AlmaLinux Kitten 10 (Lion Cub)\"\n"))
	if os == nil || os.ID != "almalinux-kitten" || os.Family != "rhel" || os.VersionID != "10" {
		t.Errorf("Kitten is %+v", os)
	}
	os, _ = parseOSRelease([]byte("NAME=\"AlmaLinux\"\nID=\"almalinux\"\nVERSION_ID=\"10.0\"\n"))
	if os == nil || os.ID != "almalinux" {
		t.Errorf("AlmaLinux is %+v", os)
	}
}
