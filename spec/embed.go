// Package spec holds Bricsen's formats: the JSON Schemas and the shared term lists.
package spec

import "embed"

// FS holds every schema and term list in this folder.
//
//go:embed *.schema.json capabilities.yaml trusted-terms.yaml uses.yaml
var FS embed.FS
