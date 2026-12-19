// Command kagi-openapi prints the OpenAPI document Kagi serves, for the contract publishing workflow.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
)

func main() {
	if err := run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "kagi-openapi:", err)
		os.Exit(1)
	}
}

func run(w io.Writer) error {
	spec, err := httpapi.ExportSpec()
	if err != nil {
		return err
	}
	_, err = w.Write(spec)
	return err
}
