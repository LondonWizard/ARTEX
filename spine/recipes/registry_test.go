package recipe_test

import (
	"context"
	"errors"
	"testing"

	recipe "github.com/bcyw/artex/spine/recipes"
)

type stubRecipe struct {
	name, category, description string
	requires                    []string
}

func (s stubRecipe) Name() string        { return s.name }
func (s stubRecipe) Category() string    { return s.category }
func (s stubRecipe) Description() string { return s.description }
func (s stubRecipe) Requires() []string  { return s.requires }
func (s stubRecipe) Probe(context.Context, *recipe.Request) (*recipe.Observation, error) {
	return nil, nil
}

func named(recipes []recipe.Recipe) []string {
	names := make([]string, len(recipes))
	for i, item := range recipes {
		names[i] = item.Name()
	}
	return names
}

func equal(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func TestRegistryRegister(t *testing.T) {
	tests := []struct {
		name    string
		recipes []recipe.Recipe
		wantErr error
	}{
		{name: "nil recipe", recipes: []recipe.Recipe{nil}, wantErr: recipe.ErrNilRecipe},
		{name: "empty name", recipes: []recipe.Recipe{stubRecipe{}}, wantErr: recipe.ErrInvalidName},
		{name: "blank name", recipes: []recipe.Recipe{stubRecipe{name: " \t"}}, wantErr: recipe.ErrInvalidName},
		{name: "duplicate", recipes: []recipe.Recipe{stubRecipe{name: "http"}, stubRecipe{name: "http"}}, wantErr: recipe.ErrDuplicate},
		{name: "category does not affect identity", recipes: []recipe.Recipe{stubRecipe{name: "http", category: "one"}, stubRecipe{name: "http", category: "two"}}, wantErr: recipe.ErrDuplicate},
		{name: "success", recipes: []recipe.Recipe{stubRecipe{name: "http"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var registry recipe.Registry
			var err error
			for _, item := range tt.recipes {
				err = registry.Register(item)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Register error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestRegistryLookup(t *testing.T) {
	tests := []struct {
		name, registered, lookup string
		wantErr                  error
	}{
		{name: "found", registered: "http", lookup: "http"},
		{name: "missing", registered: "http", lookup: "https", wantErr: recipe.ErrRecipeNotFound},
		{name: "case sensitive", registered: "HTTP", lookup: "http", wantErr: recipe.ErrRecipeNotFound},
		{name: "empty registry", lookup: "http", wantErr: recipe.ErrRecipeNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var registry recipe.Registry
			if tt.registered != "" {
				if err := registry.Register(stubRecipe{name: tt.registered}); err != nil {
					t.Fatal(err)
				}
			}
			found, err := registry.Lookup(tt.lookup)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Lookup error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && found.Name() != tt.lookup {
				t.Fatalf("Lookup name = %q, want %q", found.Name(), tt.lookup)
			}
		})
	}
}

func TestRegistryEnumeration(t *testing.T) {
	tests := []struct {
		name     string
		category string
		want     []string
	}{
		{name: "all sorted", want: []string{"a", "b", "c"}},
		{name: "category sorted", category: "network", want: []string{"a", "c"}},
		{name: "case-sensitive category", category: "Network", want: []string{}},
		{name: "missing category", category: "other", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var registry recipe.Registry
			for _, item := range []stubRecipe{
				{name: "c", category: "network"},
				{name: "b", category: "auth"},
				{name: "a", category: "network"},
			} {
				if err := registry.Register(item); err != nil {
					t.Fatal(err)
				}
			}
			got := registry.List()
			if tt.name != "all sorted" {
				got = registry.ByCategory(tt.category)
			}
			if !equal(named(got), tt.want) {
				t.Fatalf("enumeration = %v, want %v", named(got), tt.want)
			}
		})
	}
}

func TestRegistryEmptyEnumerations(t *testing.T) {
	var registry recipe.Registry
	if got := registry.List(); len(got) != 0 {
		t.Fatalf("List = %v, want empty", got)
	}
	if got := registry.ByCategory("network"); len(got) != 0 {
		t.Fatalf("ByCategory = %v, want empty", got)
	}
}
