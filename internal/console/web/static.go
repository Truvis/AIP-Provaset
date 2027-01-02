package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The static files: style sheets, scripts and icons. They hold no data, so
// they need no session and may be cached.
//
//go:embed static
var staticFiles embed.FS

type staticFile struct {
	data        []byte
	contentType string
	digest      string
}

// staticTypes are the kinds of files that may be there. The type never comes
// from a guess at the content.
var staticTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

// bundles are files that a browser gets as one and that are written in pieces,
// one for each area of the console, so that people who work side by side do not
// meet in them. The pieces are joined in the order of their names.
var bundles = map[string]string{
	"console.css": "console/", // the design (design/a)
	"app.js":      "script/",
	// The pages that are not built in the design yet. Whoever builds the last one
	// deletes both directories, these two lines and besideOld.
	"old.css": "old/",
	"old.js":  "old-script/",
}

// besideOld is console.css for a page with old content: its style stops at
// <div class="old">.
const besideOld = "console-beside-old.css"

var (
	onlyOutside = regexp.MustCompile(`@font-face\{[^}]*\}|@keyframes [\w-]+\{(?:[^{}]*\{[^}]*\})*\}`)
	ofTheRoot   = regexp.MustCompile(`((?:^|[\s,{}]))(html\b|\[data-(?:theme|accent|density)=)`)
	darkRule    = regexp.MustCompile(`([^{};/]*\[data-theme=dark\][^{}]*)\{([^{}]*)\}`)
)

// withSystemTheme repeats every rule of the dark theme for a page whose theme
// follows the computer. Without a script only the style sheet knows what the
// computer wants.
func withSystemTheme(css []byte) []byte {
	var b bytes.Buffer
	b.Write(css)
	b.WriteString("@media (prefers-color-scheme:dark){\n")
	for _, m := range darkRule.FindAllSubmatch(css, -1) {
		b.Write(bytes.ReplaceAll(bytes.TrimSpace(m[1]), []byte("[data-theme=dark]"), []byte("[data-theme=system]")))
		b.WriteString("{" + string(m[2]) + "}\n")
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// scoped puts a style sheet into a scope that ends where old content begins. A selector in a
// scope matches what is below its root, so the root itself has to be called by its name there.
func scoped(css []byte) []byte {
	outside := bytes.Join(onlyOutside.FindAll(css, -1), []byte("\n"))
	css = bytes.ReplaceAll(css, []byte(":root"), []byte(":scope"))
	css = ofTheRoot.ReplaceAll(css, []byte("$1:scope$2"))
	css = bytes.ReplaceAll(css, []byte(":scopehtml"), []byte(":scope"))
	return slices.Concat(outside, []byte("\n@scope (:root) to (.old){\n"), onlyOutside.ReplaceAll(css, nil), []byte("}\n"))
}

func loadStatic(files fs.FS) (map[string]staticFile, error) {
	out := map[string]staticFile{}
	err := fs.WalkDir(files, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		contentType := staticTypes[path.Ext(name)]
		if contentType == "" {
			return fmt.Errorf("%s: this kind of file is not served", name)
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out[strings.TrimPrefix(name, "static/")] = staticFile{data, contentType, hex.EncodeToString(sum[:8])}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for name, dir := range bundles {
		var data []byte
		for _, part := range slices.Sorted(maps.Keys(out)) {
			if strings.HasPrefix(part, dir) && path.Ext(part) == path.Ext(name) {
				data = append(append(data, out[part].data...), '\n')
				delete(out, part)
			}
		}
		if data == nil || out[name].data != nil {
			return nil, fmt.Errorf("static/%s has no files, or there is a file %s", dir, name)
		}
		if name == "console.css" {
			data = withSystemTheme(data)
			out[besideOld] = staticFile{data: scoped(data), contentType: staticTypes[".css"]}
		}
		sum := sha256.Sum256(data)
		out[name] = staticFile{data, staticTypes[path.Ext(name)], hex.EncodeToString(sum[:8])}
	}
	// The style sheet names its fonts. With their digests a browser keeps them
	// for good, too.
	for name, css := range out {
		if path.Ext(name) != ".css" {
			continue
		}
		for font, f := range out {
			if path.Ext(font) == ".woff2" {
				css.data = bytes.ReplaceAll(css.data, []byte(font), []byte(font+"?v="+f.digest))
			}
		}
		sum := sha256.Sum256(css.data)
		css.digest = hex.EncodeToString(sum[:8])
		out[name] = css
	}
	return out, nil
}

// asset returns the address of a static file. It contains the digest, so a
// browser can keep the file for good and still gets a new one after an
// update. A file that does not exist is an error of the template.
func (s *Server) asset(name string) (string, error) {
	f, ok := s.static[name]
	if !ok {
		return "", fmt.Errorf("there is no static file %q", name)
	}
	return "/static/" + name + "?v=" + f.digest, nil
}

func (s *Server) serveStatic(w http.ResponseWriter, r *Request) error {
	f, ok := s.static[r.PathValue("path")]
	if !ok {
		return core.NotFoundf("There is no page at this address.")
	}
	h := w.Header()
	h.Set("Content-Type", f.contentType)
	h.Set("ETag", `"`+f.digest+`"`)
	if r.URL.Query().Get("v") == f.digest {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r.Request, "", time.Time{}, bytes.NewReader(f.data))
	return nil
}
