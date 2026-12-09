package data

import "embed"

// FS contains the versioned algorithm catalog and detection patterns.
//
//go:embed algorithms.yaml patterns/*.yaml
var FS embed.FS
