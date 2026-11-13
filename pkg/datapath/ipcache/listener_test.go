// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipcache

import (
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/identity"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipcache"
	ipcacheMap "github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/routinggroup"
	"github.com/cilium/cilium/pkg/source"
)

type fakeMap struct {
	values map[string]ipcacheMap.RemoteEndpointInfo
}

func (m *fakeMap) Update(key bpf.MapKey, value bpf.MapValue) error {
	m.values[key.String()] = *value.(*ipcacheMap.RemoteEndpointInfo)
	return nil
}

func (m *fakeMap) Delete(key bpf.MapKey) error {
	delete(m.values, key.String())
	return nil
}

func testNode(name, ip string, labels map[string]string) nodeTypes.Node {
	return nodeTypes.Node{
		Name: name,
		IPAddresses: []nodeTypes.Address{
			{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr(ip))},
		},
		Labels: labels,
	}
}

func TestListenerRoutingGroupSkipTunnel(t *testing.T) {
	const localIP = "10.0.0.1"

	// Routing groups: grp-a selects pool=a, grp-b selects pool=b, grp-gpu
	// selects tier=gpu.
	groups := routinggroup.NewTestGroups(map[string]map[string]string{
		"grp-a":   {"pool": "a"},
		"grp-b":   {"pool": "b"},
		"grp-gpu": {"tier": "gpu"},
	})

	// Remote nodes.
	remotes := []nodeTypes.Node{
		testNode("a2", "10.0.0.2", map[string]string{"pool": "a"}),
		testNode("b1", "10.0.0.3", map[string]string{"pool": "b"}),
		testNode("none", "10.0.0.4", nil),
		testNode("b-gpu", "10.0.0.5", map[string]string{"pool": "b", "tier": "gpu"}),
	}

	tests := []struct {
		name        string
		routingMode string
		localLabels map[string]string
		hostIP      string
		noGroups    bool
		wantSkip    bool
		wantTunnel  bool
	}{
		{name: "shared group", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a"}, hostIP: "10.0.0.2", wantSkip: true, wantTunnel: true},
		{name: "no shared group", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a"}, hostIP: "10.0.0.3", wantTunnel: true},
		{name: "remote node in no group", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a"}, hostIP: "10.0.0.4", wantTunnel: true},
		{name: "local node in no group", routingMode: option.RoutingModeHybrid, localLabels: nil, hostIP: "10.0.0.4", wantTunnel: true},
		{name: "local node in two groups shares one", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a", "tier": "gpu"}, hostIP: "10.0.0.5", wantSkip: true, wantTunnel: true},
		{name: "unknown node", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a"}, hostIP: "10.0.0.9", wantTunnel: true},
		{name: "no routing groups provided", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a"}, hostIP: "10.0.0.2", noGroups: true, wantTunnel: true},
		{name: "tunnel routing mode ignores groups", routingMode: option.RoutingModeTunnel, localLabels: map[string]string{"pool": "a"}, hostIP: "10.0.0.2", wantTunnel: true},
		{name: "local endpoint has no tunnel endpoint", routingMode: option.RoutingModeHybrid, localLabels: map[string]string{"pool": "a"}, hostIP: localIP},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := statedb.New()
			nodes, err := node.NewNodeTable(db)
			require.NoError(t, err)

			txn := db.WriteTxn(nodes)
			for _, n := range remotes {
				_, _, err := nodes.Insert(txn, &node.Node{Node: n})
				require.NoError(t, err)
			}
			txn.Commit()

			lns := node.NewTestLocalNodeStore(node.LocalNode{Node: testNode("local", localIP, tt.localLabels)})
			m := &fakeMap{values: map[string]ipcacheMap.RemoteEndpointInfo{}}
			rg := routinggroup.In{Groups: groups}
			if tt.noGroups {
				rg = routinggroup.In{}
			}
			l := NewListener(m, nil, tunnel.NewTestConfigWithUnderlay(tunnel.VXLAN, tunnel.IPv4), hivetest.Logger(t), lns,
				&option.DaemonConfig{RoutingMode: tt.routingMode}, db, nodes, rg)

			prefix := cmtypes.PrefixClusterFrom(netip.MustParsePrefix("10.244.1.5/32"))
			l.OnIPIdentityCacheChange(ipcache.Upsert, prefix, nil, net.ParseIP(tt.hostIP), nil,
				ipcache.Identity{ID: identity.NumericIdentity(1234), Source: source.CustomResource}, 0, nil, 0)

			require.Len(t, m.values, 1)
			for _, v := range m.values {
				require.Equal(t, tt.wantSkip, v.Flags&ipcacheMap.FlagSkipTunnel != 0, "skip tunnel flag")
				require.Equal(t, tt.wantTunnel, v.Flags&ipcacheMap.FlagHasTunnelEndpoint != 0, "has tunnel endpoint flag")
			}
		})
	}
}
