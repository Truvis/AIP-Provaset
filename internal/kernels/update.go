package kernels

import (
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Debian and Ubuntu give every new kernel a package name of its own, such as
// linux-image-6.8.0-163-generic. An update of the installed name finds nothing
// newer. What brings a new kernel is a package without a version in its name that
// depends on the newest one: linux-image-amd64, linux-image-generic,
// linux-virtual. Ubuntu builds them from a source of their own, linux-meta.
//
// The names were compared with the package lists of Debian 12 and 13 and Ubuntu
// 22.04 and 24.04 of 26 December 2026, and what apt does with them too
// (testdata/metapackages.txt).

var (
	// bringsImage: linux-image-amd64, linux-image-6.12-cloud-amd64,
	// linux-image-generic-hwe-24.04, linux-image-extra-virtual, linux-aws.
	bringsImage = regexp.MustCompile(`^linux-(image-)?([0-9]+\.[0-9]+-)?(extra-|cloud-|rt-|uc-)?(` + flavours + `)(-lpae|-pae)?(-lts-[0-9.]+|-hwe-[0-9.]+[a-z]?|-[0-9]+\.[0-9]+[a-z]?)?(-edge|-wip)?$`)
	// aKernel is a package with the version of a kernel in its name, with the
	// release and the flavour.
	aKernel = regexp.MustCompile(`^linux-image-(?:unsigned-|uc-)?([0-9]+\.[0-9]+\.[0-9][0-9a-z.+~]*(?:-[0-9]+)?)-([a-z][a-z0-9-]*|686(?:-pae)?)$`)

	debianFlavour = regexp.MustCompile(`^((cloud|rt)-)?(amd64|arm64)$|^(rt-)?(686(-pae)?|armmp(-lpae)?)$|^(powerpc64le|s390x|riscv64)$`)
)

// flavours are the last words of the names. The architectures are those of
// Debian, and the rest are kernels of Ubuntu.
const flavours = `amd64|arm64|686|armmp|powerpc64le|s390x|riscv64|loong64|` +
	`generic|virtual|lowlatency|aws|azure|azure-fde|gcp|gke|gkeop|ibm|ibm-classic|vmware|kvm|nvidia|oem|oracle|raspi|raspi-realtime|realtime|intel-iotg|intel|intel-iot-realtime|nvidia-lowlatency|nvidia-tegra|starfive|snapdragon|xilinx-zynqmp|bluefield`

// Brings reports whether an installed package brings a machine the newest kernel
// when it is upgraded.
func Brings(name string) bool { return bringsImage.MatchString(name) }

// Named reports whether a package name has the version of one kernel in it, so
// that no newer package of that name exists.
func Named(name string) bool { return aKernel.MatchString(name) }

// ToUpgrade returns the installed packages behind an update of a kernel of Debian
// or Ubuntu: those that bring a new one, or without any the kernels themselves,
// with what Missing has to know about them. source is the kernel source as the
// feeds name it, and packages are the installed ones with their source, "" for
// the same name.
func ToUpgrade(source string, packages map[string]string) []string {
	meta := "linux-meta" + strings.TrimPrefix(source, "linux")
	var own, others, images []string
	for name, from := range packages {
		if from == "" {
			from = name
		}
		from, _ = Alias(from, "")
		switch {
		case Named(name) && from == source:
			images = append(images, name)
			if extra := "linux-modules-extra-" + strings.TrimPrefix(name, "linux-image-"); packages[extra] != "" {
				images = append(images, extra)
			}
		case !Brings(name):
		case from == meta || from == source || from == "linux-latest":
			own = append(own, name)
		case strings.HasPrefix(from, "linux-meta") || IsSource(model.EcosystemDeb, from):
			// One that has moved on to a newer series has another source than
			// the kernel that it once brought.
			others = append(others, name)
		}
	}
	for _, list := range [][]string{own, others, images} {
		if len(list) > 0 {
			slices.Sort(list)
			return list
		}
	}
	return nil
}

// Missing names the package that brings new kernels of the kind of an installed
// one, "" when this program does not know its name. installed are the names that
// ToUpgrade returned.
func Missing(distro, release, source, image string, installed []string) string {
	m := aKernel.FindStringSubmatch(image)
	if m == nil {
		return ""
	}
	flavour := m[2]
	switch distro {
	case "debian":
		if !debianFlavour.MatchString(flavour) {
			return ""
		}
		if series := strings.TrimPrefix(source, "linux-"); series != source {
			return "linux-image-" + series + "-" + flavour
		}
		return "linux-image-" + flavour
	case "ubuntu":
		hwe := strings.Contains(source+"-", "-hwe-")
		switch flavour {
		case "generic":
			// A virtual machine has the same kernel without the drivers for real
			// hardware, and without the half gigabyte of firmware.
			if !slices.Contains(installed, "linux-modules-extra-"+m[1]+"-generic") {
				flavour = "virtual"
			}
		case "lowlatency":
		case "aws", "azure", "gcp", "oracle", "kvm":
			return "linux-image-" + flavour
		case "oem":
			return "linux-image-oem-" + release
		default:
			return ""
		}
		if hwe {
			return "linux-image-" + flavour + "-hwe-" + release
		}
		if source != "linux" && source != "linux-lowlatency" {
			return ""
		}
		return "linux-image-" + flavour
	}
	return ""
}
