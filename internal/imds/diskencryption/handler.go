// Package diskencryption tells a VM whether to encrypt its root disk.
package diskencryption

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/wyattanderson/pve-imds/internal/imds"
)

// Pattern is the mux pattern the handler expects.
const Pattern = "GET /pve-imds/disk-encryption"

// NewHandler returns the handler for [Pattern] on one tap interface. It serves
// the disk-encryption block of the VM's description. A missing or invalid block
// is 404, so that a guest only acts on a complete one. While the VM's
// configuration is not known yet, the answer is 503, and the guest should retry.
//
// A request must pass [imds.CheckPrivileged].
func NewHandler(resolver imds.Resolver, log *slog.Logger, name string, ifindex int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		refuse := func(status int, reason string) {
			log.Warn("disk encryption settings refused", "remote_addr", r.RemoteAddr, "reason", reason)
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
		settings, err := imds.ParseDiskEncryption(rec.Config.Description)
		if err != nil {
			// Normal for a VM without the block.
			log.Info("no disk encryption settings", "vmid", rec.VMID, "reason", err)
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Info("disk encryption settings served", "vmid", rec.VMID, "root", settings.Root,
			"threshold", settings.Threshold, "tang", len(settings.Tang))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(settings) //nolint:errcheck,gosec
	}
}
