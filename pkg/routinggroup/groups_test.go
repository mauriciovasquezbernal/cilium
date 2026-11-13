// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package routinggroup

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNativeShareAnyGroup(t *testing.T) {
	g := NewTestGroups(map[string]map[string]string{
		"ab": {"zone": "ab"},
		"bc": {"zone2": "bc"},
	})
	a := map[string]string{"zone": "ab"}
	b := map[string]string{"zone": "ab", "zone2": "bc"} // in both groups
	c := map[string]string{"zone2": "bc"}
	none := map[string]string{"other": "x"}

	require.True(t, g.Native(a, b), "a and b share group ab")
	require.True(t, g.Native(b, c), "b and c share group bc")
	require.False(t, g.Native(a, c), "a and c share no group (non-transitive)")
	require.False(t, g.Native(a, none))
	require.False(t, g.Native(nil, nil), "nodes without labels are in no group")
	require.Equal(t, []string{"ab", "bc"}, g.Names(b))

	var nilGroups *Groups
	require.False(t, nilGroups.Native(a, a), "nil groups never match")
}

func TestUpsertSelectors(t *testing.T) {
	g := NewGroups()
	a := map[string]string{"pool": "a"}

	// nil selector selects no nodes.
	changed, err := g.upsert("g", nil)
	require.NoError(t, err)
	require.True(t, changed)
	require.False(t, g.Native(a, a))

	// Empty selector selects all nodes.
	changed, err = g.upsert("g", &metav1.LabelSelector{})
	require.NoError(t, err)
	require.True(t, changed)
	require.True(t, g.Native(a, map[string]string{"anything": "x"}))

	// Same selector again: no change.
	changed, err = g.upsert("g", &metav1.LabelSelector{})
	require.NoError(t, err)
	require.False(t, changed)

	// matchExpressions.
	changed, err = g.upsert("g", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "pool", Operator: metav1.LabelSelectorOpIn, Values: []string{"a", "b"}},
	}})
	require.NoError(t, err)
	require.True(t, changed)
	require.True(t, g.Native(a, map[string]string{"pool": "b"}))
	require.False(t, g.Native(a, map[string]string{"pool": "c"}))

	// Invalid selector: error, and the group selects no nodes.
	_, err = g.upsert("g", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "pool", Operator: "Bogus"},
	}})
	require.Error(t, err)
	require.False(t, g.Native(a, a))

	// Delete.
	require.True(t, g.delete("g"))
	require.False(t, g.delete("g"))
}

func TestChangedNotification(t *testing.T) {
	g := NewGroups()
	ch := g.Changed()
	select {
	case <-ch:
		t.Fatal("closed before notify")
	default:
	}
	g.notify()
	select {
	case <-ch:
	default:
		t.Fatal("not closed after notify")
	}
	select {
	case <-g.Changed():
		t.Fatal("new channel already closed")
	default:
	}
}
