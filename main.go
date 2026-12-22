package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/cli"
	"github.com/brittytino/envx/internal/server"
	"github.com/brittytino/envx/internal/vault"
	"github.com/brittytino/envx/web"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "server", "serve":
			if err := server.Run(server.ConfigFromEnv(), web.FS()); err != nil {
				fmt.Fprintln(os.Stderr, brand.Name+": "+err.Error())
				os.Exit(1)
			}
			return
		case "admin":
			if err := server.Admin(server.ConfigFromEnv(), os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, brand.Name+": "+err.Error())
				os.Exit(1)
			}
			return
		case "healthcheck":
			addr := os.Getenv("ENVX_ADDR")
			if addr == "" || addr[0] == ':' {
				addr = "127.0.0.1" + addr
				if addr == "127.0.0.1" {
					addr += ":8080"
				}
			}
			// Docker shows this output next to "unhealthy", so it has to say why
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/readyz")
			if err != nil {
				fmt.Println("not answering")
				os.Exit(1)
			}
			why, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
			fmt.Print(string(why))
			if resp.StatusCode != 200 {
				os.Exit(1)
			}
			return
		case "keygen":
			fmt.Println(vault.GenerateKey())
			return
		}
	}
	os.Exit(cli.Run(os.Args[1:]))
}
