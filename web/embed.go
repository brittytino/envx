// Package web embeds the static web UI.
package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html app.js style.css manifest.webmanifest sw.js icon.svg serif.woff2 manrope.woff2 art.webp fonts-LICENSE.txt
var files embed.FS

func FS() fs.FS { return files }
