package catalog

import (
	_ "embed"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

//go:embed scopes.yaml
var scopesYAML []byte

type file struct {
	Modules []struct {
		Module string `yaml:"module"`
		Block  string `yaml:"block"`
		Scopes []struct {
			Name         string `yaml:"name"`
			Description  string `yaml:"description"`
			PlatformOnly bool   `yaml:"platform_only"`
		} `yaml:"scopes"`
	} `yaml:"modules"`
	Profiles []struct {
		Name        string   `yaml:"name"`
		Description string   `yaml:"description"`
		Scopes      []string `yaml:"scopes"`
	} `yaml:"profiles"`
}

// Load reads the catalog embedded in the binary.
func Load() (*domain.Catalog, error) { return Parse(scopesYAML) }

func Parse(data []byte) (*domain.Catalog, error) {
	var f file
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	modules := make([]domain.Module, 0, len(f.Modules))
	for _, m := range f.Modules {
		module := domain.Module{Name: m.Module, Block: m.Block}
		for _, s := range m.Scopes {
			module.Scopes = append(module.Scopes, domain.ScopeEntry{Name: s.Name, Description: s.Description, PlatformOnly: s.PlatformOnly})
		}
		modules = append(modules, module)
	}
	profiles := make([]domain.Profile, 0, len(f.Profiles))
	for _, p := range f.Profiles {
		profiles = append(profiles, domain.Profile{Name: p.Name, Description: p.Description, Scopes: domain.NormalizeScopes(p.Scopes)})
	}
	return domain.NewCatalog(modules, profiles)
}
