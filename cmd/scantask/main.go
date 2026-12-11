// Command scantask is the sandbox entry point (see internal/scantask).
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/scantask"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	hc := &http.Client{Timeout: 5 * time.Minute}
	if err := scantask.Main(ctx, scantask.FromEnviron(os.Getenv), hc); err != nil {
		// The message reaches the dispatcher as the container's exit
		// reason; it never contains customer content.
		fmt.Fprintln(os.Stderr, "scan failed:", err)
		os.Exit(1)
	}
}
