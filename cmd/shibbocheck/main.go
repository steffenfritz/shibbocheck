// Command shibbocheck checks a Shibboleth IdP for configuration errors and
// vulnerabilities.
package main

import "os"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
