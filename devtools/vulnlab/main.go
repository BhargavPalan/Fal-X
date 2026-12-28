// Command vulnlab serves the intentionally vulnerable local benchmark application.
// It is meant only for testing Fal-X against a known target on loopback:
//
//	go run ./devtools/vulnlab
//	fal-x scan http://127.0.0.1:8089/xss?q=x --mode full --scope 127.0.0.1
//
// Every bug is simulated; no real vulnerability exists in the handler.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/lab"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8089", "loopback address to listen on")
	stress := flag.Bool("stress", false, "serve the extended multi-vulnerability stress lab")
	flag.Parse()
	base := "http://" + *addr
	handler := lab.Handler()
	if *stress {
		handler = lab.StressHandler()
	}
	fmt.Println("vulnlab listening on", base)
	if *stress {
		fmt.Println("profile: stress (easy + medium + hard planted bugs)")
		fmt.Println("  includes CORS API, GraphQL introspection, OpenAPI spec, sourcemap,")
		fmt.Println("  TRACE, unsafe cookies, missing headers, exposed .env/.git/SQL, /dashboard, /login")
	} else {
		fmt.Println("planted bugs:")
		for _, b := range lab.Planted() {
			fmt.Printf("  %-14s %s\n", b.Class, b.Path)
		}
	}
	fmt.Println("benchmark URLs:")
	for _, u := range lab.URLs(base) {
		fmt.Println("  ", u)
	}
	fmt.Fprintln(os.Stderr, "vulnlab is an intentionally vulnerable local test target; do not expose it publicly")
	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
