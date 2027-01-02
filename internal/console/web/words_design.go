package web

import "html/template"

// designFunctions are those that the parts of design A call, beside the ones of view.go.
func designFunctions() template.FuncMap {
	return template.FuncMap{
		"sevclass": sevClass, "sevword": sevWord, "ansclass": answerClass, "ansicon": answerIcon, "initials": initials, "sethead": newSetHead, "sure": newSure, "segment": func(text, href string) Segment { return Segment{Text: text, Href: href} },
		// wait are the rows of what waits for its maker, with or without the column of the machine.
		"wait": func(rows []vulnRow, one bool) struct {
			Rows []vulnRow
			One  bool
		} {
			return struct {
				Rows []vulnRow
				One  bool
			}{rows, one}
		},
	}
}
