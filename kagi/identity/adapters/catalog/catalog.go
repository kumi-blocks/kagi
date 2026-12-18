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
	Version int `yaml:"version"`
	Modules []struct {
		Module string `yaml:"module"`
		Block  string `yaml:"block"`
		Scopes []struct {
			Name         string   `yaml:"name"`
			Description  string   `yaml:"description"`
			PlatformOnly bool     `yaml:"platform_only"`
			Money        bool     `yaml:"money"`
			StepUp       bool     `yaml:"step_up"`
			Separated    bool     `yaml:"separated"`
			RenamedFrom  []string `yaml:"renamed_from"`
		} `yaml:"scopes"`
	} `yaml:"modules"`
	Profiles []struct {
		Name        string   `yaml:"name"`
		Description string   `yaml:"description"`
		Scopes      []string `yaml:"scopes"`
		Include     *struct {
			Modules []string `yaml:"modules"`
			Actions []string `yaml:"actions"`
			Marks   []string `yaml:"marks"`
		} `yaml:"include"`
		Exclude struct {
			Marks []string `yaml:"marks"`
		} `yaml:"exclude"`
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
			module.Scopes = append(module.Scopes, domain.ScopeEntry{
				Name: s.Name, Description: s.Description, PlatformOnly: s.PlatformOnly, Money: s.Money, StepUp: s.StepUp,
				Separated: s.Separated, RenamedFrom: s.RenamedFrom,
			})
		}
		modules = append(modules, module)
	}
	profiles := make([]domain.Profile, 0, len(f.Profiles))
	for _, p := range f.Profiles {
		profile := domain.Profile{Name: p.Name, Description: p.Description, Scopes: domain.NormalizeScopes(p.Scopes)}
		if p.Include != nil {
			profile.Rule = &domain.ProfileRule{
				Modules: p.Include.Modules, Actions: p.Include.Actions, Marks: p.Include.Marks, ExcludeMarks: p.Exclude.Marks,
			}
		}
		profiles = append(profiles, profile)
	}
	c, err := domain.NewCatalog(modules, profiles)
	if err != nil {
		return nil, err
	}
	return c.WithVersion(f.Version), nil
}
