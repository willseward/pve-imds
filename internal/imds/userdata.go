package imds

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

const userDataOpenTag = "<!--#user-data"
const networkConfigOpenTag = "<!--#network-config"
const blockPrefix = "<!--#"
const stepCertsOpenTag = "<!--#step-certs"
const sha1Size = 20
const diskEncryptionOpenTag = "<!--#disk-encryption"
const dataDisksOpenTag = "<!--#data-disks"
const userDataCloseTag = "-->"

// findBlockEnd finds the position of the closing --> for the current block.
// It uses LastIndex to allow --> sequences inside the content, but bounds the
// search to content before any subsequent <!--# block marker so that multiple
// blocks can coexist in any order.
func findBlockEnd(content string) int {
	bound := len(content)
	if idx := strings.Index(content, blockPrefix); idx > 0 {
		bound = idx
	}
	return strings.LastIndex(content[:bound], userDataCloseTag)
}

// ParseNetworkConfig extracts embedded network configuration from a Proxmox VM
// description. The format follows the same HTML comment block convention as
// user-data, wrapping a standard cloud-init network-config document (v1 or v2):
//
//	<!--#network-config
//	network:
//	  version: 2
//	  ethernets:
//	    net0:
//	      addresses:
//	        - 192.168.1.10/24
//	      routes:
//	        - to: 0.0.0.0/0
//	          via: 192.168.1.1
//	-->
//
// Returns ("", false) when no opening tag is present, no closing "-->" follows
// the opening tag, or the trimmed content is empty.
func ParseNetworkConfig(description string) (string, bool) {
	_, after, ok := strings.Cut(description, networkConfigOpenTag)
	if !ok {
		return "", false
	}

	end := findBlockEnd(after)
	if end < 0 {
		return "", false
	}

	content := strings.TrimSpace(after[:end])
	if content == "" {
		return "", false
	}

	return content, true
}

// ParseUserData extracts embedded user-data from a Proxmox VM description.
//
// User-data is declared with an HTML comment block starting with the literal
// text "<!--#user-data" and ending at the last occurrence of "-->" before any
// subsequent <!--# block marker:
//
//	<!--#user-data
//	#cloud-config
//	users:
//	  - default
//	-->
//	other unparsed text
//
// The content between the opening tag and the closing "-->" is stripped of
// leading and trailing whitespace and returned. Using the last occurrence of
// "-->" (bounded by any subsequent block) rather than the first allows the
// user-data body to contain "-->" sequences without prematurely ending the
// block.
//
// Returns ("", false) when no opening tag is present, no closing "-->" follows
// the opening tag, or the trimmed content is empty.
func ParseUserData(description string) (string, bool) {
	_, after, ok := strings.Cut(description, userDataOpenTag)
	if !ok {
		return "", false
	}

	end := findBlockEnd(after)
	if end < 0 {
		return "", false
	}

	userData := strings.TrimSpace(after[:end])
	if userData == "" {
		return "", false
	}

	return userData, true
}

// StepCert is one certificate a VM may request.
type StepCert struct {
	// Provisioner is the step-ca provisioner that signs it.
	Provisioner string `json:"provisioner"`
	// Names are its names; the first is the subject.
	Names []string `json:"names"`
	// Key is the key type the guest should generate, such as "rsa-3072". The
	// guest chooses its default when it is empty.
	Key string `json:"key,omitempty"`
}

// ParseStepCerts extracts the certificates a VM may request from the one
// step-certs block in its description, keyed by certificate name:
//
//	<!--#step-certs
//	{"web": {"provisioner": "server-identity", "names": ["web.example.com"]}}
//	-->
func ParseStepCerts(description string) (map[string]StepCert, error) {
	if strings.Count(description, stepCertsOpenTag) != 1 {
		return nil, errors.New("description must contain exactly one step-certs block")
	}
	_, after, _ := strings.Cut(description, stepCertsOpenTag)
	end := findBlockEnd(after)
	if end < 0 {
		return nil, errors.New("step-certs block is not closed")
	}
	var certs map[string]StepCert
	if err := json.Unmarshal([]byte(strings.TrimSpace(after[:end])), &certs); err != nil {
		return nil, fmt.Errorf("step-certs block: %w", err)
	}
	return certs, nil
}

// TangPin is one Tang server a VM may bind its disk to.
type TangPin struct {
	// URL is the server's base URL.
	URL string `json:"url"`
	// Thumbprint is the thumbprint of the server's advertisement signing key.
	Thumbprint string `json:"thp"`
}

// DiskEncryption says whether a VM should encrypt its root disk, and which Tang
// servers unlock it.
type DiskEncryption struct {
	Root bool `json:"root"`
	// Threshold is how many of the Tang servers are needed to unlock.
	Threshold int       `json:"threshold,omitempty"`
	Tang      []TangPin `json:"tang,omitempty"`
}

// ParseDiskEncryption extracts the one disk-encryption block in a VM's
// description:
//
//	<!--#disk-encryption
//	{"root": true, "threshold": 2, "tang": [{"url": "http://192.0.2.1:80", "thp": "..."}, ...]}
//	-->
//
// "root" is required. When it is true, so are a threshold and at least that
// many different Tang servers, each with a thumbprint. The block ends at the
// first "-->", so other comments may follow it.
func ParseDiskEncryption(description string) (*DiskEncryption, error) {
	body, err := onlyBlock(description, diskEncryptionOpenTag)
	if err != nil {
		return nil, fmt.Errorf("disk-encryption block: %w", err)
	}
	var block struct {
		DiskEncryption
		Root *bool `json:"root"`
	}
	if err := json.Unmarshal([]byte(body), &block); err != nil {
		return nil, fmt.Errorf("disk-encryption block: %w", err)
	}
	if block.Root == nil {
		return nil, errors.New(`disk-encryption block: "root" is missing`)
	}
	d := block.DiskEncryption
	d.Root = *block.Root
	if !d.Root {
		return &d, nil
	}
	if d.Threshold < 1 || len(d.Tang) < d.Threshold {
		return nil, fmt.Errorf("disk-encryption block: threshold %d does not fit %d Tang servers", d.Threshold, len(d.Tang))
	}
	seen := make(map[string]bool, 2*len(d.Tang))
	for _, pin := range d.Tang {
		u, err := url.Parse(pin.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("disk-encryption block: %q is not a Tang server URL", pin.URL)
		}
		// SHA-1 is the shortest hash that Clevis has used for these.
		if thp, err := base64.RawURLEncoding.DecodeString(pin.Thumbprint); err != nil || len(thp) < sha1Size {
			return nil, fmt.Errorf("disk-encryption block: %q is not a key thumbprint", pin.Thumbprint)
		}
		// The same key under another URL is still the same server.
		if seen[pin.URL] || seen[pin.Thumbprint] {
			return nil, fmt.Errorf("disk-encryption block: Tang server %s is listed twice", pin.URL)
		}
		seen[pin.URL], seen[pin.Thumbprint] = true, true
	}
	return &d, nil
}

// onlyBlock returns the content of the one block with this opening tag. It ends
// at the first "-->".
func onlyBlock(description, openTag string) (string, error) {
	if strings.Count(description, openTag) != 1 {
		return "", errors.New("description must contain exactly one")
	}
	_, after, _ := strings.Cut(description, openTag)
	body, _, closed := strings.Cut(after, userDataCloseTag)
	if !closed {
		return "", errors.New("not closed")
	}
	return strings.TrimSpace(body), nil
}

// DataDisk is an encrypted data disk that the guest sets up and mounts.
type DataDisk struct {
	// Serial is the disk's serial number, as set on the virtual device.
	Serial string `json:"serial"`
	// Mount is where the guest mounts the filesystem.
	Mount string `json:"mount"`
}

// DataDisks lists a VM's encrypted data disks.
type DataDisks struct {
	Disks []DataDisk `json:"disks"`
}

// ParseDataDisks extracts the one data-disks block in a VM's description:
//
//	<!--#data-disks
//	{"disks": [{"serial": "db-101", "mount": "/var/lib/db"}]}
//	-->
//
// Serials and mount points must be unique, and mount points absolute.
func ParseDataDisks(description string) (*DataDisks, error) {
	body, err := onlyBlock(description, dataDisksOpenTag)
	if err != nil {
		return nil, fmt.Errorf("data-disks block: %w", err)
	}
	var d DataDisks
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		return nil, fmt.Errorf("data-disks block: %w", err)
	}
	if len(d.Disks) == 0 {
		return nil, errors.New("data-disks block: no disks")
	}
	seen := make(map[string]bool, 2*len(d.Disks))
	for _, disk := range d.Disks {
		if disk.Serial == "" {
			return nil, errors.New("data-disks block: every disk needs a serial")
		}
		if !path.IsAbs(disk.Mount) || path.Clean(disk.Mount) != disk.Mount || disk.Mount == "/" {
			return nil, fmt.Errorf("data-disks block: %q is not a mount point", disk.Mount)
		}
		if seen[disk.Serial] || seen[disk.Mount] {
			return nil, fmt.Errorf("data-disks block: %s at %s is listed twice", disk.Serial, disk.Mount)
		}
		seen[disk.Serial], seen[disk.Mount] = true, true
	}
	return &d, nil
}
