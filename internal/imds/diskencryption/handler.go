// Package diskencryption tells a VM whether to encrypt its root disk, and which
// encrypted data disks to set up.
package diskencryption

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/wyattanderson/pve-imds/internal/imds"
)

// The mux patterns that the handlers expect.
const (
	Pattern          = "GET /pve-imds/disk-encryption"
	DataDisksPattern = "GET /pve-imds/data-disks"
)

// NewHandler returns the handler for [Pattern] on one tap interface. It serves
// the disk-encryption block of the VM's description. A missing or invalid block
// is 404, so that a guest only acts on a complete one. While the VM's
// configuration is not known yet, the answer is 503, and the guest should retry.
//
// A request must pass [imds.CheckPrivileged].
func NewHandler(resolver imds.Resolver, log *slog.Logger, name string, ifindex int32) http.HandlerFunc {
	return newHandler(resolver, log.With("settings", "disk-encryption"), name, ifindex, imds.ParseDiskEncryption)
}

// NewDataDisksHandler is like [NewHandler], for [DataDisksPattern] and the
// data-disks block.
func NewDataDisksHandler(resolver imds.Resolver, log *slog.Logger, name string, ifindex int32) http.HandlerFunc {
	return newHandler(resolver, log.With("settings", "data-disks"), name, ifindex, imds.ParseDataDisks)
}

func newHandler[T any](resolver imds.Resolver, log *slog.Logger, name string, ifindex int32, parse func(string) (*T, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		refuse := func(status int, reason string) {
			log.Warn("disk settings refused", "remote_addr", r.RemoteAddr, "reason", reason)
			http.Error(w, reason, status)
		}

		if err := imds.CheckPrivileged(r); err != nil {
			refuse(http.StatusForbidden, err.Error())
			return
		}
		rec, err := resolver.RecordByName(name, ifindex)
		if err != nil {
			refuse(http.StatusServiceUnavailable, fmt.Sprintf("identity lookup failed: %v", err))
			return
		}
		settings, err := parse(rec.Config.Description)
		if err != nil {
			// Normal for a VM without the block.
			log.Info("no disk settings", "vmid", rec.VMID, "reason", err)
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Info("disk settings served", "vmid", rec.VMID, "value", *settings)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(settings) //nolint:errcheck,gosec
	}
}
