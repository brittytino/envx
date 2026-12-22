package server

import "net/http"

// CI without stored tokens: a pipeline proves who it is with the identity token its platform signs.
func (a *App) routesTrust(mux *http.ServeMux) {}
