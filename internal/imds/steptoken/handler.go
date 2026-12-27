package steptoken

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/wyattanderson/pve-imds/internal/imds"
)

// Pattern is the mux pattern the handler expects.
const Pattern = "GET /pve-imds/step-token/{cert}"

// NewHandler returns the handler for [Pattern] on one tap interface.
//
// A request must pass [imds.CheckPrivileged].
func NewHandler(issuer *Issuer, resolver imds.Resolver, log *slog.Logger, name string, ifindex int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cert := r.PathValue("cert")
		refuse := func(status int, reason string) {
			log.Warn("step token refused", "cert", cert, "remote_addr", r.RemoteAddr, "reason", reason)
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
		want, ok := certs[cert]
		if !ok {
			refuse(http.StatusNotFound, "this VM has no certificate of that name")
			return
		}

		token, err := issuer.Issue(want.Provisioner, want.Names)
		if errors.Is(err, ErrUnknownProvisioner) {
			refuse(http.StatusNotFound, "provisioner is not configured on this node")
			return
		}
		if err != nil {
			log.Error("step token issuance failed", "vmid", rec.VMID, "cert", cert, "err", err)
			http.Error(w, "token issuance failed", http.StatusInternalServerError)
			return
		}

		log.Info("step token issued", "vmid", rec.VMID, "cert", cert, "provisioner", want.Provisioner, "names", want.Names)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, token) //nolint:errcheck
	}
}

// ListPattern is the mux pattern the list handler expects.
const ListPattern = "GET /pve-imds/step-certs"

// NewListHandler returns the handler for [ListPattern] on one tap interface. It
// tells the guest which certificates its configuration lists.
//
// A request must pass [imds.CheckPrivileged].
func NewListHandler(resolver imds.Resolver, log *slog.Logger, name string, ifindex int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		refuse := func(status int, reason string) {
			log.Warn("step certificate list refused", "remote_addr", r.RemoteAddr, "reason", reason)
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
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(certs) //nolint:errcheck,gosec
	}
}
