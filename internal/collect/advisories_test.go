package collect

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

func packed(text string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(text))
	w.Close()
	return b.String()
}

func updateinfo(cve, name, version, release string) string {
	return packed(`<?xml version="1.0" encoding="UTF-8"?><updates><update type="security"><id>X</id><references><reference id="` + cve + `" type="cve"/></references>` +
		`<pkglist><collection><package name="` + name + `" version="` + version + `" release="` + release + `" epoch="0" arch="x86_64"/></collection></pkglist></update></updates>`)
}

func repomd(file string) string {
	return `<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo"><location href="repodata/` + file + `"/><timestamp>1798049197</timestamp></data></repomd>`
}

const noAdvisories = `<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><location href="repodata/p.xml.gz"/><timestamp>1798049197</timestamp></data></repomd>`

// machine is a live target with bash 5.1-2 and the given files.
func machine(t *testing.T, distro, version string, files map[string]string) *fakeTransport {
	t.Helper()
	tree := map[string]string{"/etc/os-release": "ID=" + distro + "\nVERSION_ID=\"" + version + "\"\n", "/var/lib/rpm/rpmdb.sqlite": "x"}
	for name, text := range files {
		tree[name] = text
	}
	row := func(name, version, release string) string {
		return fmt.Sprintf("%s\t(none)\t%s\t%s\tx86_64\t%s-%s-%s.src.rpm\t(none)\tX\n", name, version, release, name, version, release)
	}
	return liveTree(t, writeTree(t, tree), map[string]fakeCmd{strings.Join(rpmQueryArgv, " "): {stdout: row("bash", "5.1", "2") + row("system-release", "2023.5.20240819", "1.amzn2023")}})
}

func ask(t *testing.T, tr Transport) *model.Facts {
	t.Helper()
	facts := collectOK(t, tr)
	if err := Advisories(t.Context(), tr, facts); err != nil {
		t.Fatal(err)
	}
	checkFactsSchema(t, facts)
	return facts
}

func TestAdvisoriesOfTheMachine(t *testing.T) {
	const repo = "/etc/yum.repos.d/x.repo"
	when := time.Unix(1798049197, 0).UTC()
	bash := func(version, release string) []model.AdvisedPackage {
		return []model.AdvisedPackage{{Name: "bash", Fixed: map[string][]string{version + "-" + release: {"CVE-2026-0001"}}}}
	}
	for name, c := range map[string]struct {
		distro, version string
		files           map[string]string
		want            model.AdvisoriesFact
	}{
		"dnf": {"ol", "9.9", map[string]string{
			repo: "[ol9_baseos]\nname=x\nbaseurl=https://user:secret@example.com/\nenabled=1\n[ol9_debug]\nenabled = 0\n",
			"/var/cache/dnf/ol9_baseos-b84601b3ea4c211b/repodata/repomd.xml":           repomd("ab-updateinfo.xml.gz"),
			"/var/cache/dnf/ol9_baseos-b84601b3ea4c211b/repodata/ab-updateinfo.xml.gz": updateinfo("CVE-2026-0001", "bash", "5.1", "3"),
			// Left over from a repository that is switched off now.
			"/var/cache/dnf/ol9_debug-b84601b3ea4c211c/repodata/repomd.xml":           repomd("ab-updateinfo.xml.gz"),
			"/var/cache/dnf/ol9_debug-b84601b3ea4c211c/repodata/ab-updateinfo.xml.gz": updateinfo("CVE-2026-0002", "bash", "9", "9"),
			"/var/cache/dnf/expired_repos.json":                                       "[]",
		}, model.AdvisoriesFact{Repos: []model.AdvisoryRepo{{ID: "ol9_baseos", Time: when}}, Packages: bash("5.1", "3")}},
		"dnf5, and a repository without advisories": {"fedora", "45", map[string]string{
			repo: "[fedora]\nenabled=1\n[updates]\n[updates-testing]\nenabled=0\n",
			"/var/cache/libdnf5/fedora-cacf678974f18610/repodata/repomd.xml":            noAdvisories,
			"/var/cache/libdnf5/updates-6f655cd2c39e9765/repodata/repomd.xml":           repomd("ab-updateinfo.xml.gz"),
			"/var/cache/libdnf5/updates-6f655cd2c39e9765/repodata/ab-updateinfo.xml.gz": updateinfo("CVE-2026-0001", "bash", "5.1", "2"),
		}, model.AdvisoriesFact{Repos: []model.AdvisoryRepo{{ID: "updates", Time: when}}, Packages: bash("5.1", "2")}},
		"yum, with a repository that was never loaded": {"amzn", "2", map[string]string{
			repo: "[amzn2-core]\nenabled = 1\n[amzn2extra-docker]\nenabled = 1\n",
			"/var/cache/yum/x86_64/2/amzn2-core/repomd.xml":        repomd("ab-updateinfo.xml.gz"),
			"/var/cache/yum/x86_64/2/amzn2-core/updateinfo.xml.gz": updateinfo("CVE-2026-0001", "bash", "5.1", "3"),
			"/var/cache/yum/x86_64/2/timedhosts":                   "x",
		}, model.AdvisoriesFact{Repos: []model.AdvisoryRepo{{ID: "amzn2-core", Time: when}}, Packages: bash("5.1", "3"), Missing: []string{"amzn2extra-docker"}}},
		"Amazon Linux 2023 stays at its release": {"amzn", "2023", map[string]string{
			repo: "[amazonlinux]\nenabled=1\n",
			"/var/cache/dnf/amazonlinux-0b2d7193efc49f8d/repodata/repomd.xml":        repomd("updateinfo.xml.gz"),
			"/var/cache/dnf/amazonlinux-0b2d7193efc49f8d/repodata/updateinfo.xml.gz": updateinfo("CVE-2026-0001", "other", "5.1", "3"),
		}, model.AdvisoriesFact{Repos: []model.AdvisoryRepo{{ID: "amazonlinux", Time: when}}, Packages: []model.AdvisedPackage{}, Pinned: "2023.5.20240819"}},
		"and follows the newest one when told": {"amzn", "2023", map[string]string{
			repo: "[amazonlinux]\nenabled=1\n", "/etc/dnf/vars/releasever": "latest\n",
			"/var/cache/dnf/amazonlinux-0b2d7193efc49f8d/repodata/repomd.xml":        repomd("updateinfo.xml.gz"),
			"/var/cache/dnf/amazonlinux-0b2d7193efc49f8d/repodata/updateinfo.xml.gz": updateinfo("CVE-2026-0001", "bash", "5.1", "3"),
		}, model.AdvisoriesFact{Repos: []model.AdvisoryRepo{{ID: "amazonlinux", Time: when}}, Packages: bash("5.1", "3")}},
	} {
		tr := machine(t, c.distro, c.version, c.files)
		facts := ask(t, tr)
		if facts.Advisories == nil || !reflect.DeepEqual(*facts.Advisories, c.want) {
			t.Errorf("%s:\ngot  %+v (%s)\nwant %+v", name, facts.Advisories, reasonOf(facts, model.UnknownAdvisories), c.want)
		}
		if text, _ := json.Marshal(facts); bytes.Contains(text, []byte("secret")) {
			t.Errorf("%s: the password of a repository is in the facts", name)
		}
	}
}

// Without a list nobody knows anything. That must never look like a machine
// without flaws.
func TestAMachineWithoutAdvisoriesIsUnknown(t *testing.T) {
	good := map[string]string{
		"/etc/yum.repos.d/x.repo":                                      "[a]\n[b]\n",
		"/var/cache/dnf/a-b84601b3ea4c211b/repodata/repomd.xml":        repomd("updateinfo.xml.gz"),
		"/var/cache/dnf/a-b84601b3ea4c211b/repodata/updateinfo.xml.gz": updateinfo("CVE-2026-0001", "bash", "5.1", "3"),
	}
	for name, c := range map[string]struct {
		change map[string]string
		reason string
	}{
		"nothing was ever loaded":         {map[string]string{"/var/cache/dnf/a-b84601b3ea4c211b/repodata/repomd.xml": ""}, "keeps no copy"},
		"no repository has advisories":    {map[string]string{"/var/cache/dnf/a-b84601b3ea4c211b/repodata/repomd.xml": noAdvisories}, "has advisories"},
		"the list was not loaded":         {map[string]string{"/var/cache/dnf/a-b84601b3ea4c211b/repodata/updateinfo.xml.gz": ""}, "has not loaded them"},
		"the list is broken":              {map[string]string{"/var/cache/dnf/a-b84601b3ea4c211b/repodata/updateinfo.xml.gz": packed("<updates><update>")}, "advisories of the repository a"},
		"the table of contents is broken": {map[string]string{"/var/cache/dnf/a-b84601b3ea4c211b/repodata/repomd.xml": "<x"}, "copy of the repository a"},
		"one of two lists is broken": {map[string]string{
			"/var/cache/dnf/b-b84601b3ea4c211b/repodata/repomd.xml": repomd("updateinfo.xml.gz"), "/var/cache/dnf/b-b84601b3ea4c211b/repodata/updateinfo.xml.gz": "no gzip"}, "advisories of the repository b"},
	} {
		files := map[string]string{}
		for path, text := range good {
			files[path] = text
		}
		for path, text := range c.change {
			if files[path] = text; text == "" {
				delete(files, path)
			}
		}
		facts := ask(t, machine(t, "ol", "9.9", files))
		if facts.Advisories != nil {
			t.Errorf("%s: %+v", name, facts.Advisories)
		}
		if !strings.Contains(reasonOf(facts, model.UnknownAdvisories), c.reason) {
			t.Errorf("%s: reason %q, want %q", name, reasonOf(facts, model.UnknownAdvisories), c.reason)
		}
	}
}

// The files are read, and no program of the package manager runs: dnf writes a
// directory for an account without rights.
func TestThePackageManagerIsNotRun(t *testing.T) {
	tr := machine(t, "ol", "9.9", map[string]string{"/var/cache/dnf/a-b84601b3ea4c211b/repodata/repomd.xml": noAdvisories})
	ask(t, tr)
	for _, program := range []string{"dnf", "dnf5", "yum", "microdnf"} {
		if tr.ran(program) {
			t.Errorf("%s was run", program)
		}
	}
	// A distribution whose rows are part of the content is not asked.
	facts := ask(t, machine(t, "almalinux", "9.9", nil))
	if facts.Advisories != nil || facts.IsUnknown(model.UnknownAdvisories) {
		t.Errorf("AlmaLinux was asked: %+v", facts.Unknown)
	}
}
