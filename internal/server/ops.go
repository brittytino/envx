package server

import "net/http"

// Running the server: status, people, settings, backups, metrics.
func (a *App) routesOps(mux *http.ServeMux) {}

func (a *App) backupLoop() {}
