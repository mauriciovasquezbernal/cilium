// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package routinggroup

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	cilium_api_v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
)

// debounce coalesces bursts of changes (e.g. many nodes joining at startup)
// into a single re-evaluation.
const debounce = time.Second

// Cell provides the routing groups and keeps them in sync with the
// CiliumRoutingGroup resources (hybrid routing mode only).
var Cell = cell.Module(
	"routing-groups",
	"Hybrid routing node groups from CiliumRoutingGroups",

	cell.Provide(NewGroups),
	cell.Invoke(registerWatchers),
)

type params struct {
	cell.In

	Logger       *slog.Logger
	DaemonConfig *option.DaemonConfig
	Groups       *Groups
	Resource     resource.Resource[*cilium_api_v2alpha1.CiliumRoutingGroup] `optional:"true"`
	DB           *statedb.DB
	Nodes        statedb.Table[*node.Node]
	NodeWriter   *node.Writer `optional:"true"`
	JobGroup     job.Group
}

func registerWatchers(p params) {
	if p.DaemonConfig.RoutingMode != option.RoutingModeHybrid || p.Resource == nil {
		return
	}
	trigger := make(chan struct{}, 1)
	kick := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}

	p.JobGroup.Add(job.OneShot("routing-group-watcher", func(ctx context.Context, _ cell.Health) error {
		for ev := range p.Resource.Events(ctx) {
			switch ev.Kind {
			case resource.Sync:
				p.Logger.Info("Routing groups synced", logfields.Count, len(p.Groups.snapshot()))
				kick()
			case resource.Upsert:
				changed, err := p.Groups.upsert(ev.Object.Name, ev.Object.Spec.NodeSelector)
				if err != nil {
					p.Logger.Warn("Invalid node selector in CiliumRoutingGroup, it selects no nodes",
						logfields.Name, ev.Object.Name, logfields.Error, err)
				}
				if changed {
					p.Logger.Info("Routing group updated", logfields.Name, ev.Object.Name)
					kick()
				}
			case resource.Delete:
				if p.Groups.delete(ev.Object.Name) {
					p.Logger.Info("Routing group deleted", logfields.Name, ev.Object.Name)
					kick()
				}
			}
			ev.Done(nil)
		}
		return nil
	}))

	// Node label changes (and new nodes) can change membership too. Remote
	// node updates already re-run the route handlers for that node, but the
	// ipcache entries behind it still need their flags recomputed, and a new
	// node may host endpoints whose entries were written before it was known.
	p.JobGroup.Add(job.OneShot("routing-group-node-watcher", func(ctx context.Context, _ cell.Health) error {
		wtxn := p.DB.WriteTxn(p.Nodes)
		changes, err := p.Nodes.Changes(wtxn)
		wtxn.Commit()
		if err != nil {
			return fmt.Errorf("subscribing to node changes: %w", err)
		}
		defer changes.Close()

		known := map[string]map[string]string{}
		for {
			batch, watch := changes.Next(p.DB.ReadTxn())
			for change := range batch {
				name := change.Object.Fullname()
				if change.Deleted {
					delete(known, name)
					continue
				}
				old, found := known[name]
				if !found || !maps.Equal(old, change.Object.Labels) {
					known[name] = maps.Clone(change.Object.Labels)
					kick()
				}
			}
			select {
			case <-ctx.Done():
				return nil
			case <-watch:
			}
		}
	}))

	p.JobGroup.Add(job.OneShot("routing-group-reevaluate", func(ctx context.Context, _ cell.Health) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-trigger:
			}
			// Coalesce further changes.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(debounce):
			}
			select {
			case <-trigger:
			default:
			}

			// Routes first, so a node pair switching to native has its direct
			// route before the ipcache stops tunneling to it. (The reverse
			// switch has a short window where the flag is still set; fine for
			// a PoC.)
			if p.NodeWriter != nil {
				if err := p.NodeWriter.Refresh(ctx, node.LinuxNodeReconciler); err != nil {
					p.Logger.Warn("Refreshing node routes after routing group change failed", logfields.Error, err)
				}
			}
			p.Logger.Info("Routing group membership re-evaluated", "groups", p.Groups.snapshot())
			p.Groups.notify()
		}
	}))
}
