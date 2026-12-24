// Command gen writes, or with -check compares, the product files of the scope catalog from the contracts of the
// products: go run ./kagi/identity/adapters/catalog/gen [-check] -out <dir> <product>=<openapi document>...
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog/contract"
)

func main() {
	check := flag.Bool("check", false, "fail when a product file differs from the product's contract, and write nothing")
	out := flag.String("out", "kagi/identity/adapters/catalog/products", "directory of the product files")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "gen: no <product>=<openapi document> given")
		os.Exit(2)
	}
	failed := false
	for _, arg := range flag.Args() {
		product, source, ok := strings.Cut(arg, "=")
		if !ok {
			fmt.Fprintf(os.Stderr, "gen: %q is not <product>=<openapi document>\n", arg)
			os.Exit(2)
		}
		if err := generate(product, source, *out, *check); err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

func generate(product, source, out string, check bool) error {
	document, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	generated, err := contract.Extract(document)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	target := filepath.Join(out, product+".yaml")
	if !check {
		if err = os.WriteFile(target, generated, 0o644); err != nil { //nolint:gosec // a file of the repository, not a secret
			return err
		}
		fmt.Printf("generated %s from %s\n", target, source)
		return nil
	}
	current, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, generated) {
		return fmt.Errorf("%s differs from %s: run make contracts", target, source)
	}
	return nil
}
