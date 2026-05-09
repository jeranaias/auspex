package ui

import "embed"

// Templates is the embedded HTML template filesystem.
//
//go:embed templates/*.html
var Templates embed.FS
