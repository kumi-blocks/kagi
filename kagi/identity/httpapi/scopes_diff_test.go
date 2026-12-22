package httpapi_test

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// TestScopeCatalogAnswersWhatItAnsweredBeforeTheContracts compares GET /v1/scopes with the answers recorded while the
// whole catalog was written by hand in Kagi (testdata/scopes_before_*.json). Every module, scope, mark, profile and
// rule of before is there with the same value; the answer may only have more, and a profile only the scopes the catalog
// did not have then. The one value that changed owner is the description of a scope that comes from a contract, which is
// now the contract's text. The recording has the later edits of two decisions: kanri:tenants:lifecycle asks for fresh_mfa
// in place of step_up (ADR 40); and kagi:tenants:write, kagi:tenants:onboard and kagi:branding:read left the catalog,
// kagi:users:mfa, kagi:idps:write and kagi:messaging:write ask for fresh_mfa and the descriptions no longer say who
// holds the scope, which is in callers (ADR 42).
func TestScopeCatalogAnswersWhatItAnsweredBeforeTheContracts(t *testing.T) {
	s := newServer(t)
	descriptions := readContractDescriptions(t)
	for name, tenantID := range map[string]ids.UUID{"tenant": identitytest.TenantID, "platform": identitytest.PlatformID} {
		data, err := os.ReadFile("testdata/scopes_before_" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var before map[string]any
		if err = json.Unmarshal(data, &before); err != nil {
			t.Fatal(err)
		}
		now := s.call("GET", "/v1/scopes", "", s.sign(tenantID, "anyone")).expect(t, 200, "").body

		for _, module := range before["modules"].([]any) {
			for _, scope := range module.(map[string]any)["scopes"].([]any) {
				entry := scope.(map[string]any)
				if description, ok := descriptions[entry["name"].(string)]; ok {
					entry["description"] = description
				}
			}
		}
		dropNewScopes(before, now)
		for _, difference := range listMissing(name, before, now) {
			t.Error(difference)
		}
	}
}

// dropNewScopes takes from the profiles of now the scopes the catalog of before did not have: a rule of a profile gives
// it every scope a contract adds. A scope of before that a profile did not hold stays, and is a difference.
func dropNewScopes(before, now map[string]any) {
	known := map[string]bool{}
	for _, module := range before["modules"].([]any) {
		for _, scope := range module.(map[string]any)["scopes"].([]any) {
			known[readName(scope)] = true
		}
	}
	for _, profile := range now["profiles"].([]any) {
		entry := profile.(map[string]any)
		entry["scopes"] = slices.DeleteFunc(entry["scopes"].([]any), func(scope any) bool { return !known[scope.(string)] })
	}
}

// listMissing answers what of before is not in now with the same value. Lists of objects are matched by name, so now
// may have more of them and in another order; every other value has to be equal.
func listMissing(path string, before, now any) []string {
	switch want := before.(type) {
	case map[string]any:
		got, ok := now.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s: %v is no longer an object", path, now)}
		}
		var missing []string
		for key, value := range want {
			found, ok := got[key]
			if !ok {
				missing = append(missing, fmt.Sprintf("%s.%s is gone", path, key))
				continue
			}
			missing = append(missing, listMissing(path+"."+key, value, found)...)
		}
		return missing
	case []any:
		got, ok := now.([]any)
		if !ok {
			return []string{fmt.Sprintf("%s: %v is no longer a list", path, now)}
		}
		byName := map[string]any{}
		for _, item := range got {
			if name := readName(item); name != "" {
				byName[name] = item
			}
		}
		if len(byName) != len(got) {
			if !reflect.DeepEqual(want, got) {
				return []string{fmt.Sprintf("%s: %v, was %v", path, got, want)}
			}
			return nil
		}
		var missing []string
		for _, item := range want {
			name := readName(item)
			found, ok := byName[name]
			if !ok {
				missing = append(missing, fmt.Sprintf("%s[%s] is gone", path, name))
				continue
			}
			missing = append(missing, listMissing(path+"["+name+"]", item, found)...)
		}
		return missing
	default:
		if !reflect.DeepEqual(before, now) {
			return []string{fmt.Sprintf("%s: %v, was %v", path, now, before)}
		}
		return nil
	}
}

func readName(item any) string {
	object, _ := item.(map[string]any)
	for _, key := range []string{"name", "module"} {
		if name, ok := object[key].(string); ok {
			return name
		}
	}
	return ""
}

func readContractDescriptions(t *testing.T) map[string]string {
	t.Helper()
	descriptions := map[string]string{}
	for _, product := range []string{"kura", "nagare", "kanri", "kiroku"} {
		data, err := os.ReadFile("../adapters/catalog/products/" + product + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := contract.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, scope := range parsed.Scopes {
			descriptions[scope.Name] = scope.Description
		}
	}
	return descriptions
}

func TestListMissingSeesWhatAnAnswerLost(t *testing.T) {
	before := map[string]any{"modules": []any{
		map[string]any{"module": "a", "scopes": []any{map[string]any{"name": "a:b:read", "money": true}, map[string]any{"name": "a:c:read", "money": false}}},
	}, "profiles": []any{map[string]any{"name": "viewer", "scopes": []any{"a:b:read", "a:c:read"}}}}
	more := map[string]any{"modules": []any{
		map[string]any{"module": "z", "scopes": []any{}},
		map[string]any{"module": "a", "label": "A", "scopes": []any{
			map[string]any{"name": "a:d:read", "money": false}, map[string]any{"name": "a:c:read", "money": false}, map[string]any{"name": "a:b:read", "money": true, "label": "B"},
		}},
	}, "profiles": []any{map[string]any{"name": "viewer", "scopes": []any{"a:b:read", "a:c:read"}}}, "extra": 1}
	if missing := listMissing("x", before, more); len(missing) != 0 {
		t.Fatalf("a superset is refused: %v", missing)
	}
	less := map[string]any{"modules": []any{
		map[string]any{"module": "a", "scopes": []any{map[string]any{"name": "a:b:read", "money": false}}},
	}, "profiles": []any{map[string]any{"name": "viewer", "scopes": []any{"a:b:read", "a:c:read", "a:d:read"}}}}
	if missing := listMissing("x", before, less); len(missing) != 3 {
		t.Fatalf("a changed mark, a scope that is gone and a profile that grew: %v", missing)
	}
}

func TestDropNewScopesKeepsAnOldScopeAProfileGained(t *testing.T) {
	before := map[string]any{"modules": []any{
		map[string]any{"module": "a", "scopes": []any{map[string]any{"name": "a:b:read"}, map[string]any{"name": "a:b:write"}}},
	}, "profiles": []any{map[string]any{"name": "viewer", "scopes": []any{"a:b:read"}}}}
	answer := func(scopes ...any) map[string]any {
		return map[string]any{"modules": before["modules"], "profiles": []any{map[string]any{"name": "viewer", "scopes": scopes}}}
	}
	for name, tc := range map[string]struct {
		now  map[string]any
		want int
	}{
		"a new scope":          {answer("a:b:read", "a:c:read"), 0},
		"an old scope gained":  {answer("a:b:read", "a:b:write", "a:c:read"), 1},
		"an old scope dropped": {answer("a:c:read"), 1},
	} {
		dropNewScopes(before, tc.now)
		if missing := listMissing("x", before, tc.now); len(missing) != tc.want {
			t.Errorf("%s: %v", name, missing)
		}
	}
}
