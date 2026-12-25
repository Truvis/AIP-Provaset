// Package fonts holds the fonts of the reports. A PDF must carry its fonts, and
// an HTML report asks no server for one. README.md says where each file comes
// from and under which licence.
package fonts

import (
	"embed"
	"fmt"
)

//go:embed pdf/*.ttf web/*.woff2
var files embed.FS

//go:embed pdf/LICENSE-*.txt web/LICENSE-*.txt
var licences embed.FS

// PDF returns a font for the PDF writer, for example "NotoSans-Regular".
func PDF(name string) []byte { return must("pdf/" + name + ".ttf") }

// Web returns a font for the HTML writer, for example "instrument-sans-latin".
func Web(name string) []byte { return must("web/" + name + ".woff2") }

func must(name string) []byte {
	data, err := files.ReadFile(name)
	if err != nil {
		panic(fmt.Sprintf("the font %s is not part of the program", name))
	}
	return data
}

// Licences returns the texts of the licences by file name.
func Licences() map[string]string {
	out := map[string]string{}
	for _, dir := range []string{"pdf", "web"} {
		list, _ := licences.ReadDir(dir)
		for _, f := range list {
			data, _ := licences.ReadFile(dir + "/" + f.Name())
			out[dir+"/"+f.Name()] = string(data)
		}
	}
	return out
}
