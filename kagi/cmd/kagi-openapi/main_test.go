package main

import (
	"bytes"
	"os"
	"testing"
)

func TestPrintsTheCommittedContract(t *testing.T) {
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("../../api/openapi/kagi.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), committed) {
		t.Fatal("kagi-openapi does not print kagi/api/openapi/kagi.v1.yaml")
	}
}
