// Package web embeds the static web UI.
package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html app.js style.css manifest.webmanifest sw.js icon.svg
var files embed.FS

func FS() fs.FS { return files }
