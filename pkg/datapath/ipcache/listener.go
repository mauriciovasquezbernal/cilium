// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipcache

import (
	"context"
	"log/slog"
	"net"
	"net/netip"

	"github.com/cilium/statedb"
	"go4.org/netipx"

	"github.com/cilium/cilium/pkg/bpf"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	ipcacheMap "github.com/cilium/cilium/pkg/maps/ipcache"
	monitorAPI "github.com/cilium/cilium/pkg/monitor/api"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/routinggroup"
)

// monitorNotify is an interface to notify the monitor about ipcache changes.
type monitorNotify interface {
	SendEvent(typ int, event any) error
}

type Map interface {
	Update(key bpf.MapKey, value bpf.MapValue) error
	Delete(key bpf.MapKey) error
}

// BPFListener implements the ipcache.IPIdentityMappingBPFListener
// interface with an IPCache store that is backed by BPF maps.
type BPFListener struct {
	logger *slog.Logger
	// bpfMap is the BPF map that this listener will update when events are
	// received from the IPCache.
	bpfMap Map

	// monitorNotify is used to notify the monitor about ipcache updates
	monitorNotify monitorNotify

	// tunnelConf holds the tunneling configuration.
	tunnelConf tunnel.Config

	localNodeStore *node.LocalNodeStore

	// hybridRouting is true when the routing mode is hybrid. Only then are
	// routing groups used to skip the tunnel for remote endpoints.
	hybridRouting bool
	db            *statedb.DB
	nodes         statedb.Table[*node.Node]
	routingGroups *routinggroup.Groups
}

// NewListener returns a new listener to push IPCache entries into BPF maps.
func NewListener(m Map, mn monitorNotify, tunnelConf tunnel.Config, logger *slog.Logger, localNodeStore *node.LocalNodeStore,
	dcfg *option.DaemonConfig, db *statedb.DB, nodes statedb.Table[*node.Node], rg routinggroup.In) *BPFListener {
	return &BPFListener{
		logger:         logger,
		bpfMap:         m,
		monitorNotify:  mn,
		tunnelConf:     tunnelConf,
		localNodeStore: localNodeStore,
		hybridRouting:  dcfg != nil && dcfg.RoutingMode == option.RoutingModeHybrid,
		db:             db,
		nodes:          nodes,
		routingGroups:  rg.Groups,
	}
}

// nativePeer reports whether the node owning tunnelEndpoint shares a routing
// group with the local node (given the local node's labels). It returns
// false if the node is unknown or no group matches, so the entry keeps the
// default (tunnel) behavior.
func (l *BPFListener) nativePeer(localLabels map[string]string, tunnelEndpoint netip.Addr) bool {
	if !l.hybridRouting || l.routingGroups == nil || l.db == nil || l.nodes == nil {
		return false
	}
	txn := l.db.ReadTxn()
	for n := range l.nodes.List(txn, node.NodeByAddress(cmtypes.AddrClusterFrom(tunnelEndpoint.Unmap(), 0))) {
		if n.Local == nil && l.routingGroups.Native(localLabels, n.Labels) {
			return true
		}
	}
	return false
}

func (l *BPFListener) notifyMonitor(modType ipcache.CacheModification,
	prefix netip.Prefix, oldHostIP, newHostIP net.IP, oldID *ipcache.Identity,
	newID ipcache.Identity, encryptKey uint8, k8sMeta *ipcache.K8sMetadata) {
	var (
		k8sNamespace, k8sPodName string
		newIdentity, oldIdentity uint32
		oldIdentityPtr           *uint32
	)

	if l.monitorNotify == nil {
		return
	}

	if k8sMeta != nil {
		k8sNamespace = k8sMeta.Namespace
		k8sPodName = k8sMeta.PodName
	}

	newIdentity = newID.ID.Uint32()
	if oldID != nil {
		oldIdentity = oldID.ID.Uint32()
		oldIdentityPtr = &oldIdentity
	}

	switch modType {
	case ipcache.Upsert:
		msg := monitorAPI.IPCacheUpsertedMessage(prefix.String(), newIdentity, oldIdentityPtr,
			newHostIP, oldHostIP, encryptKey, k8sNamespace, k8sPodName)
		l.monitorNotify.SendEvent(monitorAPI.MessageTypeAgent, msg)
	case ipcache.Delete:
		msg := monitorAPI.IPCacheDeletedMessage(prefix.String(), newIdentity, oldIdentityPtr,
			newHostIP, oldHostIP, encryptKey, k8sNamespace, k8sPodName)
		l.monitorNotify.SendEvent(monitorAPI.MessageTypeAgent, msg)
	}
}

// OnIPIdentityCacheChange is called whenever there is a change of state in the
// IPCache (pkg/ipcache).
// TODO (FIXME): GH-3161.
//
// 'oldIPIDPair' is ignored here, because in the BPF maps an update for the
// IP->ID mapping will replace any existing contents; knowledge of the old pair
// is not required to upsert the new pair.
func (l *BPFListener) OnIPIdentityCacheChange(modType ipcache.CacheModification, cidrCluster cmtypes.PrefixCluster,
	oldHostIP, newHostIP net.IP, oldID *ipcache.Identity, newID ipcache.Identity,
	encryptKey uint8, k8sMeta *ipcache.K8sMetadata, endpointFlags uint8) {
	prefix := cidrCluster.AsPrefix()

	scopedLog := l.logger.With(
		logfields.IPAddr, prefix,
		logfields.Identity, newID,
		logfields.Modification, modType,
	)

	scopedLog.Debug("Daemon notified of IP-Identity cache state change")

	l.notifyMonitor(modType, prefix, oldHostIP, newHostIP, oldID, newID, encryptKey, k8sMeta)

	// TODO - see if we can factor this into an interface under something like
	// pkg/datapath instead of in the daemon directly so that the code is more
	// logically located.

	// Update BPF Maps.

	key := ipcacheMap.NewKey(prefix, uint16(cidrCluster.ClusterID()))

	switch modType {
	case ipcache.Upsert:
		var tunnelEndpoint netip.Addr
		var localLabels map[string]string
		if newHostIP != nil {
			ln, err := l.localNodeStore.Get(context.Background())
			if err != nil {
				logging.Fatal(l.logger, "Failed to retrieve local node")
			}
			localLabels = ln.Labels

			// If the hostIP is specified and it doesn't point to
			// the local host, then the ipcache should be populated
			// with the hostIP so that this traffic can be guided
			// to a tunnel endpoint destination.
			switch l.tunnelConf.UnderlayProtocol() {
			case tunnel.IPv4:
				nodeIPv4 := ln.GetNodeIP(false)
				if addr, ok := netipx.FromStdIP(newHostIP); ok && addr.Is4() && addr != nodeIPv4 {
					tunnelEndpoint = addr
				}
			case tunnel.IPv6:
				nodeIPv6 := ln.GetNodeIP(true)
				if addr, ok := netipx.FromStdIP(newHostIP); ok && addr != nodeIPv6 {
					tunnelEndpoint = addr
				}
			}
		}
		// Hybrid routing: skip the tunnel for endpoints on nodes that share
		// a routing group with the local node. The userspace ipcache never
		// stores this flag, so it's recomputed from scratch on every write,
		// including the replay done after routing group changes.
		if tunnelEndpoint.IsValid() && l.nativePeer(localLabels, tunnelEndpoint) {
			endpointFlags |= uint8(ipcacheMap.FlagSkipTunnel)
			scopedLog.Debug("Skipping tunnel for endpoint in a shared routing group",
				logfields.TunnelPeer, tunnelEndpoint)
		}
		value := ipcacheMap.NewValue(uint32(newID.ID), tunnelEndpoint, encryptKey,
			ipcacheMap.RemoteEndpointInfoFlags(endpointFlags))
		err := l.bpfMap.Update(&key, &value)
		if err != nil {
			scopedLog.Warn(
				"unable to update bpf map",
				logfields.Error, err,
				logfields.Key, key,
				logfields.Value, value,
			)
		}
	case ipcache.Delete:
		err := l.bpfMap.Delete(&key)
		if err != nil {
			scopedLog.Warn(
				"unable to delete from bpf map",
				logfields.Key, key,
			)
		}
	default:
		scopedLog.Warn("cache modification type not supported")
	}
}
