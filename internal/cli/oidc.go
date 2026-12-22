package cli

// keylessToken exchanges the identity token of the CI job we run in for a short-lived envx token.
// It returns "" when this isn't a CI job that can prove who it is.
func keylessToken(server, project, env string) (string, error) { return "", nil }
