package hosts

import (
	"strings"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
)

// Two kinds of ssh config come from hosts/:
//
//   - the workstation's: an entry for every host, each with the daily key of its domain
//     (Touch ID). It stays on the workstation.
//   - a host's own, for the hosts its reach names: no keys on the host — it logs in with the
//     workstation's key through the agent forwarded to it, so Touch ID confirms there too.
//     The workstation renders it into that host's snapshot only.
//
// A host with jump is reached through that host (ProxyJump) in both.

// A host with an fqdn: that a CA in keys/hostca vouches for is checked by its certificate
// only: its entry names the fqdn as HostKeyAlias and nimble's known_hosts file with the CA
// lines (keys.KnownHosts) as the only one, and ssh learns no host key on the first login.

// SnapshotSSHConfig is where a host's own ssh entries are in its snapshot.
const SnapshotSSHConfig = "ssh/config"

// HostKnownHosts is nimble's known_hosts file on a host, as its snapshot's ssh entries name
// it (the snapshot is ~/.nimble there).
const HostKnownHosts = "~/.nimble/cache/known_hosts"

// SSHConfig renders the workstation's ssh client entries for all hosts: each uses the keys
// of its domain's label; managed hosts forward the agent (sudo there asks for Touch ID).
// ids gives the identity files of a label in the order ssh offers them: the post-quantum
// key first where ssh knows its type, then the daily key, then the old keys of a handover,
// for the hosts that don't have the new key yet. cas are the host CAs, knownHosts the file
// with their lines.
func SSHConfig(c *config.Config, ids func(label string) []string, cas []keys.HostCA, knownHosts string) string {
	hs, _ := config.Hosts()
	var b strings.Builder
	for _, h := range hs {
		if !connectable(h) {
			continue
		}
		var files []string
		if d, err := c.Domain(h.Domain); err == nil {
			for _, f := range ids(d.Label) {
				files = append(files, nimble.Tilde(f))
			}
		}
		b.WriteString(entry(h, "", files, h.Managed(), certLines(h, cas, knownHosts)))
	}
	return b.String()
}

// certLines are the lines of an entry that check host h by its certificate ("" when no CA
// vouches for its fqdn).
func certLines(h config.Host, cas []keys.HostCA, knownHosts string) string {
	alias := keys.CertHost(h, cas)
	if alias == "" {
		return ""
	}
	return "  HostKeyAlias " + alias + "\n  UserKnownHostsFile " + knownHosts + "\n  StrictHostKeyChecking yes\n"
}

// HostSSHConfig renders host from's own ssh entries: the hosts its reach names ("all":
// every host but itself) and the hosts they are reached through. "" when it reaches none.
// cas are the host CAs: the snapshot carries their file (HostKnownHosts).
func HostSSHConfig(from config.Host, hs []config.Host, cas []keys.HostCA) string {
	byName := map[string]config.Host{}
	for _, h := range hs {
		byName[h.Name] = h
	}
	want := map[string]bool{}
	var add func(name string)
	add = func(name string) {
		h, ok := byName[name]
		if !ok || name == from.Name || want[name] || !connectable(h) {
			return
		}
		want[name] = true
		add(h.Jump) // through a host other than from itself: that one needs an entry too
	}
	for _, r := range from.Reach {
		if r == "all" {
			for _, h := range hs {
				add(h.Name)
			}
		} else {
			add(r)
		}
	}
	var b strings.Builder
	for _, h := range hs { // in hosts/ order: sorted by name
		if want[h.Name] {
			b.WriteString(entry(h, from.Name, nil, false, certLines(h, cas, HostKnownHosts)))
		}
	}
	return b.String()
}

// connectable: a host ssh connects to (a workstation isn't one, nor a host without address).
func connectable(h config.Host) bool { return !h.Workstation() && h.Address != "" }

// entry is one Host block. from is where ssh runs ("" for the workstation): a host reached
// through from itself is connected to directly. Managed hosts get the agent forwarded, so
// sudo there is confirmed with the workstation's key; addKeys adds a key to the agent the
// first time it is used (only where the keys are). cert holds the lines that check the host
// by its certificate.
func entry(h config.Host, from string, ids []string, addKeys bool, cert string) string {
	var b strings.Builder
	b.WriteString("Host " + h.Name + "\n  HostName " + h.Address + "\n  User " + h.AdminUser() + "\n")
	if h.Jump != "" && h.Jump != from {
		b.WriteString("  ProxyJump " + h.Jump + "\n")
	}
	b.WriteString(cert)
	for _, id := range ids {
		b.WriteString("  IdentityFile " + id + "\n")
	}
	if h.Managed() {
		b.WriteString("  ForwardAgent yes\n")
		if addKeys {
			b.WriteString("  AddKeysToAgent yes\n")
		}
	}
	return b.String() + "\n"
}
