// Package recipe provides request recipes and bounded HTTP observations.
package recipe

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Recipe is a named probe. Requires lists external executables used by the probe.
type Recipe interface {
	Name() string
	Category() string
	Description() string
	Requires() []string
	Probe(context.Context, *Request) (*Observation, error)
}

// Registry stores recipes. Its zero value is ready for use.
type Registry struct {
	mu      sync.RWMutex
	recipes map[string]Recipe
}

var (
	ErrInvalidName    = errors.New("recipe name is required")
	ErrNilRecipe      = errors.New("recipe is nil")
	ErrDuplicate      = errors.New("recipe already registered")
	ErrRecipeNotFound = errors.New("recipe not found")
)

func validName(name string) bool { return strings.TrimSpace(name) != "" }

// Register adds a recipe. Names are compared exactly and duplicates are rejected.
func (r *Registry) Register(recipe Recipe) error {
	if recipe == nil {
		return ErrNilRecipe
	}
	name := recipe.Name()
	if !validName(name) {
		return ErrInvalidName
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recipes == nil {
		r.recipes = make(map[string]Recipe)
	}
	if _, exists := r.recipes[name]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicate, name)
	}
	r.recipes[name] = recipe
	return nil
}

// Lookup finds a recipe by its exact name.
func (r *Registry) Lookup(name string) (Recipe, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	recipe, ok := r.recipes[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrRecipeNotFound, name)
	}
	return recipe, nil
}

// List returns all recipes sorted by name. Each call returns an independent slice.
func (r *Registry) List() []Recipe {
	r.mu.RLock()
	defer r.mu.RUnlock()
	recipes := make([]Recipe, 0, len(r.recipes))
	for _, recipe := range r.recipes {
		recipes = append(recipes, recipe)
	}
	sort.Slice(recipes, func(i, j int) bool { return recipes[i].Name() < recipes[j].Name() })
	return recipes
}

// ByCategory returns recipes with the exact category, sorted by name.
func (r *Registry) ByCategory(category string) []Recipe {
	r.mu.RLock()
	defer r.mu.RUnlock()
	recipes := make([]Recipe, 0)
	for _, recipe := range r.recipes {
		if recipe.Category() == category {
			recipes = append(recipes, recipe)
		}
	}
	sort.Slice(recipes, func(i, j int) bool { return recipes[i].Name() < recipes[j].Name() })
	return recipes
}
