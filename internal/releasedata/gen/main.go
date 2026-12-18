// Command gen refreshes the embedded release data. Run via
// `go generate ./internal/releasedata`; it writes into ./data and leaves the
// existing files untouched if a download or validation fails.
package main

import (
	"fmt"
	"os"

	"github.com/steffenfritz/shibbocheck/internal/releasedata"
)

func main() {
	if err := releasedata.Regenerate("data"); err != nil {
		fmt.Fprintln(os.Stderr, "gen: keeping existing release data:", err)
		os.Exit(1)
	}
	fmt.Println("gen: release data updated from", releasedata.BaseURL, "and", releasedata.EOLBaseURL)
}
