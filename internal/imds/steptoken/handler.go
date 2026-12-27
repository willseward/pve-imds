package steptoken

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/wyattanderson/pve-imds/internal/imds"
)

// Pattern is the mux pattern the handler expects.
const Pattern = "GET /pve-imds/step-token/{kind}"

// NewHandler returns the handler for [Pattern] on one tap interface.
//
// A request must pass [imds.CheckPrivileged].
func NewHandler(issuer *Issuer, resolver imds.Resolver, log *slog.Logger, name string, ifindex int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kind := r.PathValue("kind")
		refuse := func(status int, reason string) {
			log.Warn("step token refused", "kind", kind, "remote_addr", r.RemoteAddr, "reason", reason)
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
		certs, err := imds.ParseStepCerts(rec.Config.Description)
		if err != nil {
			refuse(http.StatusNotFound, err.Error())
			return
		}
		names, ok := certs[kind]
		if !ok {
			refuse(http.StatusNotFound, "this VM has no certificate of that kind")
			return
		}

		token, err := issuer.Issue(kind, names)
		if errors.Is(err, ErrUnknownKind) {
			refuse(http.StatusNotFound, "kind is not configured on this node")
			return
		}
		if err != nil {
			log.Error("step token issuance failed", "vmid", rec.VMID, "kind", kind, "err", err)
			http.Error(w, "token issuance failed", http.StatusInternalServerError)
			return
		}

		log.Info("step token issued", "vmid", rec.VMID, "kind", kind, "names", names)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, token) //nolint:errcheck
	}
}
