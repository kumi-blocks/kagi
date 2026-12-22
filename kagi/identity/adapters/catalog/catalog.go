package catalog

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"go.yaml.in/yaml/v3"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

//go:embed scopes.yaml
var scopesYAML []byte

//go:embed products/*.yaml
var productFiles embed.FS

const productsDir = "products"

type file struct {
	Modules []struct {
		Module string `yaml:"module"`
		Block  string `yaml:"block"`
		// Contract names the product whose contract declares the scopes of the module, in products/<contract>.yaml.
		Contract string `yaml:"contract"`
		Scopes   []struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
			Label       struct {
				En string `yaml:"en"`
				Pt string `yaml:"pt"`
			} `yaml:"label"`
			Callers      []auth.Caller `yaml:"callers"`
			Tenant       auth.Reach    `yaml:"tenant"`
			Grants       auth.Grant    `yaml:"grants"`
			PlatformOnly bool          `yaml:"platform_only"`
			Money        bool          `yaml:"money"`
			StepUp       bool          `yaml:"step_up"`
			FreshMFA     bool          `yaml:"fresh_mfa"`
			Separated    bool          `yaml:"separated"`
		} `yaml:"scopes"`
	} `yaml:"modules"`
	Baseline []string `yaml:"baseline"`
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

// Load reads the catalog embedded in the binary: Kagi's own scopes, the baseline and the profiles from scopes.yaml,
// and the scopes of each product from the file generated from its contract.
func Load() (*domain.Catalog, error) {
	products, err := fs.Sub(productFiles, productsDir)
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	return Parse(scopesYAML, products)
}

func Parse(data []byte, products fs.FS) (*domain.Catalog, error) {
	var f file
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	modules := make([]domain.Module, 0, len(f.Modules))
	var contracts []string
	for _, m := range f.Modules {
		module := domain.Module{Name: m.Module, Block: m.Block}
		if m.Contract != "" {
			if len(m.Scopes) > 0 {
				return nil, fmt.Errorf("catalog: module %s lists scopes and also reads them from a contract", m.Module)
			}
			scopes, err := readProductScopes(products, m.Contract, m.Module)
			if err != nil {
				return nil, err
			}
			module.Scopes = scopes
			contracts = append(contracts, m.Contract)
		}
		for _, s := range m.Scopes {
			module.Scopes = append(module.Scopes, domain.ScopeEntry{
				Name: s.Name, Description: s.Description, Label: domain.ScopeLabel{En: s.Label.En, Pt: s.Label.Pt},
				PlatformOnly: s.PlatformOnly, Money: s.Money, StepUp: s.StepUp, FreshMFA: s.FreshMFA, Separated: s.Separated,
				Callers: s.Callers, Tenant: s.Tenant, Grants: s.Grants,
			})
		}
		modules = append(modules, module)
	}
	if err := checkEveryProductIsRead(products, contracts); err != nil {
		return nil, err
	}
	if err := markBaseline(modules, f.Baseline); err != nil {
		return nil, err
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
	return domain.NewCatalog(modules, profiles)
}

func readProductScopes(products fs.FS, name, module string) ([]domain.ScopeEntry, error) {
	if products == nil {
		return nil, fmt.Errorf("catalog: module %s reads the contract %s, and there is no product file", module, name)
	}
	data, err := fs.ReadFile(products, name+".yaml")
	if err != nil {
		return nil, fmt.Errorf("catalog: module %s: %w", module, err)
	}
	product, err := contract.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("catalog: %s.yaml: %w", name, err)
	}
	if product.Module != module {
		return nil, fmt.Errorf("catalog: %s.yaml declares the module %s, not %s", name, product.Module, module)
	}
	return product.ListScopes(), nil
}

// checkEveryProductIsRead refuses a product file no module names, which would be a product whose scopes nobody can hold.
func checkEveryProductIsRead(products fs.FS, contracts []string) error {
	if products == nil {
		return nil
	}
	entries, err := fs.ReadDir(products, ".")
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), path.Ext(entry.Name()))
		if !slices.Contains(contracts, name) {
			return fmt.Errorf("catalog: no module reads the product file %s", entry.Name())
		}
	}
	return nil
}

func markBaseline(modules []domain.Module, baseline []string) error {
	for _, name := range baseline {
		found := false
		for _, m := range modules {
			for i := range m.Scopes {
				if m.Scopes[i].Name == name {
					m.Scopes[i].Baseline, found = true, true
				}
			}
		}
		if !found {
			return fmt.Errorf("catalog: baseline scope %s is not in the catalog", name)
		}
	}
	return nil
}
