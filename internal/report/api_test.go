package report

import (
	"io"

	"provaset/internal/model"
)

// The signatures docs/API.md section 10 promises. internal/apicheck pins the
// same ones. This copy lets the package prove them on its own.
var (
	_ func(io.Writer, *model.Report) error = WriteJSON
	_ func(io.Writer, *model.Report) error = WriteTable
	_ func(*model.Report) int              = ExitCode
)
