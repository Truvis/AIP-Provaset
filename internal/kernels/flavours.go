package kernels

import (
	"regexp"
	"strings"
)

// Kernels of SUSE, Azure Linux, Amazon Linux and Oracle Linux.
//
// SUSE builds one kernel per flavour, each from a source package with the name of
// the flavour: kernel-default, kernel-azure, kernel-rt, kernel-64kb. The packages
// kernel-source, kernel-syms and kernel-obs-build come from sources of their own
// and hold no kernel. kernel-default-base is a smaller build of kernel-default for
// virtual machines. It holds the kernel itself and stands in its place.
//
// Azure Linux has kernel, kernel-64k, kernel-hwe and a few for its own hosts.
// Amazon Linux names newer kernels kernel6.12, and Oracle Linux has a second one
// next to its Unbreakable Enterprise Kernel.
const (
	suseFlavours = `default|default-base|64kb|azure|debug|kvmsmall|lpae|longterm|pae|preempt|rt|rt_debug|vanilla|vanilla-base|zfcpdump`
	moreSources  = `^kernel-(` + suseFlavours + `|source|source-azure|source-rt|source-longterm|syms|syms-azure|syms-rt|syms-longterm|obs-build|obs-qa|docs|docs-azure|docs-rt|hwe|mshv|uvm|lpg-innovate|ueknext|headers)$|^kernel[0-9]+\.[0-9]+$`
	moreImages   = `^kernel-(` + suseFlavours + `|hwe|mshv|uvm|lpg-innovate|ueknext|ueknext-core)$|^kernel[0-9]+\.[0-9]+$`
)

var flavoured = regexp.MustCompile(`^kernel-(` + suseFlavours + `)$`)

// IsFlavoured reports whether a binary package holds a kernel of SUSE, whose
// release ends with the flavour: 6.4.0-150700.53.3-default. kernel-rt and
// kernel-debug are also names of Enterprise Linux, where the release looks
// different.
func IsFlavoured(name string) bool { return flavoured.MatchString(name) }

// Flavour is the end of the release of such a kernel. The smaller build says the
// same as the full one.
func Flavour(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(name, "kernel-"), "-base")
}
