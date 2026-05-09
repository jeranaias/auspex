package wrapper

import (
	"fmt"
	"sort"
	"sync"
)

// Registry holds all wrappers available to the orchestrator.
//
// Wrappers register themselves at process start; the orchestrator looks
// them up by name when an invocation request arrives.
type Registry struct {
	mu       sync.RWMutex
	wrappers map[string]Wrapper
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{wrappers: map[string]Wrapper{}}
}

// Register adds a wrapper to the registry. Returns an error on name conflict.
func (r *Registry) Register(w Wrapper) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := w.Name()
	if name == "" {
		return fmt.Errorf("wrapper Name() returned empty string")
	}
	if _, exists := r.wrappers[name]; exists {
		return fmt.Errorf("wrapper %q already registered", name)
	}
	r.wrappers[name] = w
	return nil
}

// Get returns the wrapper with the given name, or (nil, false) if absent.
func (r *Registry) Get(name string) (Wrapper, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	w, ok := r.wrappers[name]
	return w, ok
}

// Names returns the registered wrapper names in sorted order.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.wrappers))
	for k := range r.wrappers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// List returns descriptors for every registered wrapper.
func (r *Registry) List() []Descriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Descriptor, 0, len(r.wrappers))
	for _, w := range r.wrappers {
		out = append(out, descriptorOf(w))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Descriptor is a read-only summary of a registered wrapper.
type Descriptor struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	RiskTier    string   `yaml:"risk_tier" json:"risk_tier"`
	Category    string   `yaml:"category" json:"category"`
	BurnClass   string   `yaml:"burn_class" json:"burn_class"`
	SideEffects []string `yaml:"side_effects" json:"side_effects"`
}

func descriptorOf(w Wrapper) Descriptor {
	return Descriptor{
		Name:        w.Name(),
		Description: w.Description(),
		RiskTier:    w.RiskTier(),
		Category:    w.Category(),
		BurnClass:   w.BurnClass(),
		SideEffects: w.SideEffectsDeclared(),
	}
}

// DefaultRegistry is the package-level registry that wrappers should
// register against in their package init() if they want to be available
// without explicit construction.
var DefaultRegistry = NewRegistry()
