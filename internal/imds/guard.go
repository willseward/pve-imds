package imds

import (
	"errors"
	"net"
	"net/http"
	"strconv"
)

// privilegedPorts is the first source port an unprivileged process can bind.
const privilegedPorts = 1024

// CheckPrivileged guards endpoints that hand out the VM's identity. The request
// must carry "Metadata: true" and come from a source port below 1024, so that
// unprivileged guest processes and naive request forgery are refused.
func CheckPrivileged(r *http.Request) error {
	if r.Header.Get("Metadata") != "true" {
		return errors.New(`missing "Metadata: true" header`)
	}
	_, portText, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return errors.New("source port must be below 1024")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port >= privilegedPorts {
		return errors.New("source port must be below 1024")
	}
	return nil
}
