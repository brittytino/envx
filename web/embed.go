// Package web embeds the static web UI.
package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html lost.html theme.js icons.js scenes.js core.js nav.js charts.js help.js qr.js org.js project.js settings.js connect.js admin.js server.js account.js app.js style.css manifest.webmanifest sw.js icon.svg sans.woff2 mono.woff2 art.webp dev.webp stage.webp main.webp fonts-LICENSE.txt
var files embed.FS

func FS() fs.FS { return files }
