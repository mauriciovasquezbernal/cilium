// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipcache

import (
	"context"
	"log/slog"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"

	"github.com/cilium/cilium/pkg/ipcache"
	ipcacheMap "github.com/cilium/cilium/pkg/maps/ipcache"
	monitorAgent "github.com/cilium/cilium/pkg/monitor/agent"
	"github.com/cilium/cilium/pkg/routinggroup"
)

// Cell is a cell that provides and registers the listener which synchronizes
// the userspace ipcache with the corresponding BPF map.
var Cell = cell.Module(
	"ipcache-bpf-listener",
	"IPCache BPF Listener",

	cell.Provide(NewListener),
	cell.ProvidePrivate(
		func(m *ipcacheMap.Map) Map { return m },
		func(agent monitorAgent.Agent) monitorNotify { return agent },
	),

	cell.Invoke(func(lifecycle cell.Lifecycle, listener *BPFListener, ipc *ipcache.IPCache) {
		// AddListener synchronously replays the existing IPCache entries to the listener, which
		// writes them to the BPF map. The dependency on the listener, and thus on the map, and the
		// registration happening in the OnStart hook, guarantee that the replay runs after the
		// inner BPF map is initialized.
		lifecycle.Append(cell.Hook{OnStart: func(cell.HookContext) error {
			ipc.AddListener(listener)
			return nil
		}})
	}),
	cell.Invoke(registerRoutingGroupReplay),
)

// registerRoutingGroupReplay rewrites every BPF ipcache entry after a routing
// group re-evaluation, so the skip-tunnel flag follows membership changes.
func registerRoutingGroupReplay(listener *BPFListener, ipc *ipcache.IPCache, rg routinggroup.In, jg job.Group, logger *slog.Logger) {
	if !listener.hybridRouting || rg.Groups == nil {
		return
	}
	jg.Add(job.OneShot("ipcache-routing-group-replay", func(ctx context.Context, _ cell.Health) error {
		changed := rg.Groups.Changed()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-changed:
			}
			// Subscribe to the next change before replaying, so a change
			// that happens during the replay isn't missed.
			changed = rg.Groups.Changed()
			logger.Info("Replaying ipcache to recompute skip-tunnel flags after routing group change")
			ipc.DumpToListener(listener)
		}
	}))
}
