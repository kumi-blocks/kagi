package kumi

import (
	"testing"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog"
)

// A scope without an audience is left out of aud without an error, and its product then refuses every token.
func TestEveryModuleOfTheCatalogHasAnAudience(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, module := range c.ListModules(true) {
		for _, scope := range module.Scopes {
			audiences, err := buildAudiences([]string{scope.Name})
			if err != nil {
				t.Fatal(err)
			}
			if len(audiences) != 1 || audiences[0] != module.Name {
				t.Errorf("%s has the audiences %v, want %s", scope.Name, audiences, module.Name)
			}
		}
	}
}
