package content

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
)

const kernelLines = `{"kind":"kernel","schema_version":"1.0","feed":"kernel-cna","feed_time":"%TIME%","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use","trees":[{"name":"6.12","version":"6.12.123","checked":[]}],"rules":1}
{"part":"nf_tables","needs":["NF_TABLES"]}
{"ids":["2099-0001"],"rules":[0]}
`

func kernelBundle(t testing.TB, time, raw string) testBundle {
	t.Helper()
	raw = strings.Replace(raw, "%TIME%", time, 1)
	b := testBundle{data: packed(t, raw), entry: model.Bundle{Kind: model.BundleKernel, Path: "kernel.jsonl.gz", RawSize: int64(len(raw)), Records: strings.Count(raw, "\n") - 1,
		Feed: "kernel-cna", URL: "https://www.cve.org/CVERecord?id={id}", Licence: "CVE Terms of Use"}}
	if err := b.entry.FeedTime.UnmarshalText([]byte(time)); err != nil {
		t.Fatal(err)
	}
	return b.sealed()
}

func (f *fixture) withKernel(version string, list ...testBundle) func(*model.Index) {
	return func(idx *model.Index) {
		f.withBundles(list...)(idx)
		idx.SchemaVersion, idx.MinEngine = version, model.IndexMinEngine15
	}
}

func TestPartsOfTheKernel(t *testing.T) {
	const monday, tuesday, wednesday = "2026-12-21T00:00:00Z", "2026-12-22T00:00:00Z", "2026-12-23T00:00:00Z"
	f := newFixture(t)
	rows := rowsBundle(t, "12", feedTime, opensslLine)
	f.publish(1, threeDetections(t), f.withKernel(model.IndexSchema15, rows, kernelBundle(t, tuesday, kernelLines)))
	for name, set := range map[string]*Set{"pulled": f.mustPull(), "stored": mustLoad(t, f)} {
		if m := set.Rows.KernelParts(); m == nil {
			t.Errorf("%s: no parts of the kernel", name)
		}
		if b := bundleInfo(t, set, "kernel.jsonl.gz"); b.Status != model.BundleCurrent || b.Kind != model.BundleKernel {
			t.Errorf("%s: %+v", name, b)
		}
	}

	// A bad file, and one of an earlier day: the last good one stays, and nothing else suffers.
	for version, c := range map[int64]struct {
		bundle testBundle
		why    string
	}{
		2: {kernelBundle(t, wednesday, strings.Replace(kernelLines, `"rules":[0]`, `"rules":[7]`, 1)), ""},
		3: {kernelBundle(t, monday, kernelLines), ""},
	} {
		f := newFixture(t)
		f.publish(1, threeDetections(t), f.withKernel(model.IndexSchema15, rows, kernelBundle(t, tuesday, kernelLines)))
		f.mustPull()
		f.publish(version, threeDetections(t), f.withKernel(model.IndexSchema15, rows, c.bundle))
		set := f.mustPull()
		if b := bundleInfo(t, set, "kernel.jsonl.gz"); b.Status != model.BundleLastGood || b.Reason == "" {
			t.Errorf("version %d: %+v", version, b)
		}
		if set.Rows.KernelParts() == nil || affected(set, "12") != "CVE-2099-0001" {
			t.Errorf("version %d: the last good file or the rows are gone", version)
		}
	}

	// Without a good one before, nobody knows the parts, and the rows still count.
	f = newFixture(t)
	f.publish(1, threeDetections(t), f.withKernel(model.IndexSchema15, rows, kernelBundle(t, tuesday, "{}\n{}\n{}\n")))
	set := f.mustPull()
	if b := bundleInfo(t, set, "kernel.jsonl.gz"); b.Status != model.BundleMissing || set.Rows.KernelParts() != nil || affected(set, "12") != "CVE-2099-0001" {
		t.Errorf("%+v", b)
	}

	// An index of before does not have such a file.
	f = newFixture(t)
	f.publish(1, threeDetections(t), f.withKernel(model.IndexSchema14, kernelBundle(t, tuesday, kernelLines)))
	if _, err := f.pull(); err == nil {
		t.Error("an index of version 1.4 has parts of the kernel, and nobody minds")
	}
}

// TestTheKernelFileOfThePipeline reads the file that comes with the pipeline with the eyes of
// the scanner.
func TestTheKernelFileOfThePipeline(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "pipeline", "provaforge", "data", "kernel", "kernel.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	raw := unpackAll(t, data)
	head, _, _ := strings.Cut(raw, "\n")
	_, rest, _ := strings.Cut(head, `"feed_time":"`)
	b := kernelBundle(t, rest[:len("2026-12-24T14:49:13Z")], raw)
	b.data = data
	f := newFixture(t)
	f.now = b.entry.FeedTime.AddDate(0, 0, 1)
	f.publish(1, threeDetections(t), f.withKernel(model.IndexSchema15, b.sealed()))
	set, err := f.pull()
	if err != nil {
		t.Fatal(err)
	}
	if i := bundleInfo(t, set, "kernel.jsonl.gz"); i.Status != model.BundleCurrent || set.Rows.KernelParts() == nil {
		t.Errorf("%+v", i)
	}
}

func unpackAll(t testing.TB, data []byte) string {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
