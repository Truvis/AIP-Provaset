package core

import (
	"context"
	"time"
)

// Setting is a stored value that no configuration file holds, for example the
// time of the last content pull. Keys are "<package>.<name>". What a user
// configures belongs into the configuration file or into a table of its own.
type Setting struct {
	Key       string
	Value     []byte // JSON
	Sealed    Sealed // set instead of Value for a secret
	UpdatedAt time.Time
	UpdatedBy Actor
}

// SettingReader reads settings.
type SettingReader interface {
	// Setting returns not found for a key that was never set.
	Setting(ctx context.Context, key string) (Setting, error)
}

// SettingWriter changes settings.
type SettingWriter interface {
	SetSetting(ctx context.Context, s Setting) error
	DeleteSetting(ctx context.Context, key string) error
}
