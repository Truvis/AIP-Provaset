package main

import (
	"fmt"
	"io"
	"os"

	"provaset/internal/safetest"
)

// loadRules reads the file that says which devices may be asked harmless questions.
func loadRules(path string) (*safetest.Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%s has more than %d bytes", path, maxConfigBytes)
	}
	return safetest.ParseRules(data)
}
