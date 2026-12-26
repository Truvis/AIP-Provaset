package kernels

import (
	"os"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// TestNamesOfRealPackages holds the rules against the kernel packages of four
// real package lists. Every name that a command can have exists there.
func TestNamesOfRealPackages(t *testing.T) {
	raw, err := os.ReadFile("testdata/metapackages.txt")
	if err != nil {
		t.Fatal(err)
	}
	metas, images, named := map[string]bool{}, 0, 0
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for _, line := range lines {
		if f := strings.Fields(line); f[0] != "#" && f[2] == "M" {
			metas[f[0]+" "+f[1]+" "+f[4]] = true
			if !Brings(f[4]) || Named(f[4]) {
				t.Errorf("%s: %s brings a kernel, and nobody knows", line, f[4])
			}
		}
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if f[0] == "#" || f[2] != "K" {
			continue
		}
		images++
		if !Named(f[4]) || Brings(f[4]) {
			t.Errorf("%s is a kernel, and nobody knows", line)
		}
		source, _ := Alias(f[3], "")
		for _, extra := range [][]string{nil, {"linux-modules-extra-" + strings.TrimPrefix(strings.TrimPrefix(f[4], "linux-image-"), "unsigned-")}} {
			if m := Missing(f[0], f[1], source, f[4], extra); m != "" {
				named++
				if !metas[f[0]+" "+f[1]+" "+m] {
					t.Errorf("%s: %s does not exist", line, m)
				}
			}
		}
	}
	if len(metas) < 300 || images < 200 || named < 200 {
		t.Errorf("%d packages that bring a kernel, %d kernels, a name for %d", len(metas), images, named)
	}
}

// Finding of 26 December 2026: "--only-upgrade linux-image-6.8.0-31-generic"
// updates nothing on Ubuntu, because the next kernel has another name.
func TestToUpgrade(t *testing.T) {
	for name, tt := range map[string]struct {
		distro, release, source string
		packages                string // name=source
		want, missing           string
	}{
		"Ubuntu server":               {"ubuntu", "24.04", "linux", "linux-image-6.8.0-31-generic=linux linux-modules-6.8.0-31-generic=linux linux-modules-extra-6.8.0-31-generic=linux linux-image-generic=linux-meta linux-generic=linux-meta linux-headers-generic=linux-meta linux-libc-dev=linux", "linux-generic linux-image-generic", ""},
		"Ubuntu virtual machine":      {"ubuntu", "24.04", "linux", "linux-image-6.8.0-31-generic=linux linux-virtual=linux-meta linux-image-virtual=linux-meta", "linux-image-virtual linux-virtual", ""},
		"Ubuntu without one":          {"ubuntu", "24.04", "linux", "linux-image-6.8.0-31-generic=linux linux-modules-6.8.0-31-generic=linux", "linux-image-6.8.0-31-generic", "linux-image-virtual"},
		"the same with drivers":       {"ubuntu", "24.04", "linux", "linux-image-6.8.0-31-generic=linux linux-modules-extra-6.8.0-31-generic=linux", "linux-image-6.8.0-31-generic linux-modules-extra-6.8.0-31-generic", "linux-image-generic"},
		"a newer series":              {"ubuntu", "22.04", "linux-hwe-6.8", "linux-image-6.8.0-94-generic=linux-hwe-6.8 linux-image-generic-hwe-22.04=linux-meta-hwe-6.8", "linux-image-generic-hwe-22.04", ""},
		"a newer series without one":  {"ubuntu", "22.04", "linux-hwe-6.8", "linux-image-6.8.0-94-generic=linux-hwe-6.8", "linux-image-6.8.0-94-generic", "linux-image-virtual-hwe-22.04"},
		"in a cloud":                  {"ubuntu", "24.04", "linux-aws", "linux-image-6.8.0-1008-aws=linux-aws linux-aws=linux-meta-aws linux-image-aws=linux-meta-aws linux-image-generic=linux-meta", "linux-aws linux-image-aws", ""},
		"that moved to a new series":  {"ubuntu", "24.04", "linux-aws", "linux-image-6.8.0-1008-aws=linux-aws linux-image-aws=linux-meta-aws-7.0", "linux-image-aws", ""},
		"Debian":                      {"debian", "12", "linux", "linux-image-6.1.0-21-amd64=linux linux-image-amd64=linux linux-libc-dev=linux linux-base=linux-base", "linux-image-amd64", ""},
		"Debian without one":          {"debian", "12", "linux", "linux-image-6.1.0-21-amd64=linux", "linux-image-6.1.0-21-amd64", "linux-image-amd64"},
		"Debian in a cloud":           {"debian", "13", "linux", "linux-image-6.12.57+deb13-cloud-amd64=linux", "linux-image-6.12.57+deb13-cloud-amd64", "linux-image-cloud-amd64"},
		"the second kernel of Debian": {"debian", "12", "linux-6.12", "linux-image-6.12.90+deb12-amd64=linux-6.12", "linux-image-6.12.90+deb12-amd64", "linux-image-6.12-amd64"},
		"Debian 10":                   {"debian", "10", "linux", "linux-image-4.19.0-21-amd64=linux linux-image-amd64=linux-latest", "linux-image-amd64", ""},
		"a kernel nobody knows":       {"ubuntu", "24.04", "linux-ibm", "linux-image-6.8.0-1005-ibm=linux-ibm", "linux-image-6.8.0-1005-ibm", ""},
		"no kernel":                   {"debian", "12", "linux", "linux-libc-dev=linux", "", ""},
	} {
		packages := map[string]string{}
		for _, p := range strings.Fields(tt.packages) {
			name, source, _ := strings.Cut(p, "=")
			packages[name] = source
		}
		got := ToUpgrade(tt.source, packages)
		if !slices.Equal(got, strings.Fields(tt.want)) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
		missing := ""
		if len(got) > 0 && !slices.ContainsFunc(got, Brings) {
			missing = Missing(tt.distro, tt.release, tt.source, got[0], got)
		}
		if missing != tt.missing {
			t.Errorf("%s: %q is to be installed, want %q", name, missing, tt.missing)
		}
	}
}

// A kernel with the fix that only has to be started is another thing than one
// that is newer and has the flaw too.
func TestNoteOfAWaitingKernel(t *testing.T) {
	image := func(version, onDisk string) model.PkgFact {
		return model.PkgFact{Version: onDisk, Manager: model.ManagerDpkg, Source: "linux-signed-amd64", SourceVersion: version}
	}
	yes, no := true, false
	facts := func(newer *bool) *model.Facts {
		return &model.Facts{Kernel: &model.KernelFact{Release: "6.1.0-21-amd64", Package: "linux-image-6.1.0-21-amd64", PackageVersion: "6.1.90-1", NewerInstalled: newer}, Pkg: map[string]model.PkgFact{
			"linux-image-6.1.0-21-amd64": image("6.1.90+1", "6.1.90-1"), "linux-image-6.1.0-59-amd64": image("6.1.195+1", "6.1.195-1"),
			"linux-libc-dev": {Version: "6.1.999-1", Manager: model.ManagerDpkg, Source: "linux"},
		}}
	}
	for _, tt := range []struct {
		newer      *bool
		next, want string
	}{
		{&yes, "6.1.195-1", "a newer kernel is installed and waits for a restart"},
		{&no, "", ""},
		{nil, "", ""},
	} {
		if got := Note(facts(tt.newer), "linux-image-6.1.0-21-amd64", 2); got != tt.want {
			t.Errorf("%q, want %q", got, tt.want)
		}
		after, next := AfterRestart(facts(tt.newer))
		if tt.next == "" {
			if after != nil || next != nil {
				t.Errorf("starts %+v next", next)
			}
		} else if next == nil || next.Version != tt.next || len(after.Pkg) != 1 || after.Kernel.PackageVersion != tt.next {
			t.Errorf("starts %+v next, facts %+v", next, after)
		}
	}
}
