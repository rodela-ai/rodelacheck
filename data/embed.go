package data

import "embed"

// FS contains the detection patterns. The algorithm catalog is not embedded;
// it is downloaded from the public RPRS catalog or supplied with --data.
//
//go:embed patterns/*.yaml
var FS embed.FS
