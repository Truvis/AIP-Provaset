// Package windows holds the set-up script for Windows machines, so that the console can offer it for download. The
// scripts are beside this file. They run on the machines of the user and never here.
package windows

import _ "embed"

// PrepareName is the name of the script.
const PrepareName = "Prepare-ProvasetTarget.ps1"

// Prepare is scripts/windows/Prepare-ProvasetTarget.ps1, byte for byte.
//
//go:embed Prepare-ProvasetTarget.ps1
var Prepare []byte
