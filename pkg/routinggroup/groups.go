// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package routinggroup implements node routing groups for hybrid routing
// mode. Groups are defined by CiliumRoutingGroup resources, each selecting
// nodes by label. Two nodes route pod traffic natively (without
// encapsulation) if at least one group selects both of them; otherwise the
// traffic is tunneled.
package routinggroup

import (
	"slices"

	"github.com/cilium/hive/cell"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/cilium/cilium/pkg/lock"
)

// In lets consumers depend on the routing groups optionally, so hives that
// don't include this package's cell still work (groups are then never
// matched and traffic keeps the default behavior).
type In struct {
	cell.In

	Groups *Groups `optional:"true"`
}

// Groups holds the node selectors of all routing groups.
type Groups struct {
	mu        lock.RWMutex
	selectors map[string]labels.Selector // group name -> node selector
	descs     map[string]string          // group name -> selector description, for change detection
	changed   chan struct{}              // closed (and replaced) after a re-evaluation
}

// NewGroups returns an empty set of routing groups.
func NewGroups() *Groups {
	return &Groups{
		selectors: map[string]labels.Selector{},
		descs:     map[string]string{},
		changed:   make(chan struct{}),
	}
}

// Native reports whether two nodes, given their labels, share at least one
// routing group. Nil or empty groups never match.
func (g *Groups) Native(a, b map[string]string) bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	la, lb := labels.Set(a), labels.Set(b)
	for _, sel := range g.selectors {
		if sel.Matches(la) && sel.Matches(lb) {
			return true
		}
	}
	return false
}

// Names returns the names of the groups selecting a node with the given
// labels, sorted.
func (g *Groups) Names(l map[string]string) []string {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var names []string
	for name, sel := range g.selectors {
		if sel.Matches(labels.Set(l)) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Changed returns a channel that is closed after the next re-evaluation,
// i.e. once routes have been refreshed for a membership change. Consumers
// (such as the ipcache BPF listener) then recompute their own state.
func (g *Groups) Changed() <-chan struct{} {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.changed
}

// notify wakes up all consumers waiting on Changed.
func (g *Groups) notify() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.changed)
	g.changed = make(chan struct{})
}

// upsert sets the selector of a group. A nil selector selects no nodes. It
// returns an error for invalid selectors, in which case the group selects no
// nodes. It reports whether the stored selector changed.
func (g *Groups) upsert(name string, ls *metav1.LabelSelector) (bool, error) {
	// labels.Nothing() and labels.Everything() both stringify to "", so
	// describe "selects nothing" explicitly.
	sel, desc := labels.Nothing(), "<nothing>"
	var err error
	if ls != nil {
		if s, e := metav1.LabelSelectorAsSelector(ls); e != nil {
			err = e
		} else {
			sel, desc = s, "selector:"+s.String()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	old, found := g.descs[name]
	g.selectors[name] = sel
	g.descs[name] = desc
	return !found || old != desc, err
}

// delete removes a group. It reports whether the group existed.
func (g *Groups) delete(name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, found := g.selectors[name]
	delete(g.selectors, name)
	delete(g.descs, name)
	return found
}

// snapshot returns a copy of the group selectors (for tests and debugging).
func (g *Groups) snapshot() map[string]string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make(map[string]string, len(g.descs))
	for name, desc := range g.descs {
		out[name] = desc
	}
	return out
}

// NewTestGroups returns routing groups for tests: group name -> matchLabels.
func NewTestGroups(groups map[string]map[string]string) *Groups {
	g := NewGroups()
	for name, ml := range groups {
		g.upsert(name, &metav1.LabelSelector{MatchLabels: ml})
	}
	return g
}
