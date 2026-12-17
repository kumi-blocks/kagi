package migrations

import "embed"

//go:embed identity/*.sql
var FS embed.FS
