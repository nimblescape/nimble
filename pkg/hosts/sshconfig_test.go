package hosts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
)

// swan and grizzly share a VLAN; grizzly is reached only through swan. edge is behind
// grizzly, vm is an ssh entry, mac the workstation.
func lab() []config.Host {
	return []config.Host{
		{Name: "edge", Address: "10.0.30.2", Jump: "grizzly"},
		{Name: "grizzly", Address: "10.0.20.5", Jump: "swan"},
		{Name: "mac", Mode: "workstation"},
		{Name: "swan", Address: "swan.example.com", Reach: []string{"grizzly"}},
		{Name: "vm", Address: "vm.example.com", User: "hannes", Mode: "ssh"},
	}
}

func find(hs []config.Host, name string) config.Host {
	for _, h := range hs {
		if h.Name == name {
			return h
		}
	}
	return config.Host{}
}

func TestHostSSHConfig(t *testing.T) {
	hs := lab()
	// swan: grizzly is reached through swan itself, so directly; no keys, the agent goes on
	got := HostSSHConfig(find(hs, "swan"), hs, nil)
	want := "Host grizzly\n  HostName 10.0.20.5\n  User debian\n  ForwardAgent yes\n\n"
	if got != want {
		t.Errorf("swan:\n%s\nwant:\n%s", got, want)
	}

	// all: every host but itself and the workstation; a host on the way gets its ProxyJump
	edge := config.Host{Name: "edge2", Address: "e", Reach: []string{"all"}}
	got = HostSSHConfig(edge, append(hs, edge), nil)
	for _, w := range []string{"Host edge\n", "Host grizzly\n  HostName 10.0.20.5\n  User debian\n  ProxyJump swan\n", "Host swan\n",
		"Host vm\n  HostName vm.example.com\n  User hannes\n\n"} {
		if !strings.Contains(got, w) {
			t.Errorf("reach all: missing %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "Host mac") || strings.Contains(got, "Host edge2") || strings.Contains(got, "IdentityFile") || strings.Contains(got, "AddKeysToAgent") {
		t.Errorf("reach all:\n%s", got)
	}

	// reaching edge pulls in the hosts on its way: grizzly (through swan) and swan
	build := config.Host{Name: "build", Address: "b", Reach: []string{"edge"}}
	got = HostSSHConfig(build, append(hs, build), nil)
	if !strings.Contains(got, "Host edge\n  HostName 10.0.30.2\n  User debian\n  ProxyJump grizzly\n") ||
		!strings.Contains(got, "Host grizzly\n") || !strings.Contains(got, "Host swan\n") || strings.Contains(got, "Host vm") {
		t.Errorf("reach edge:\n%s", got)
	}

	// grizzly reaching edge: edge is behind grizzly itself, so directly
	g := find(hs, "grizzly")
	g.Reach = []string{"edge"}
	if got := HostSSHConfig(g, hs, nil); got != "Host edge\n  HostName 10.0.30.2\n  User debian\n  ForwardAgent yes\n\n" {
		t.Errorf("grizzly:\n%s", got)
	}

	// no reach: nothing
	if got := HostSSHConfig(find(hs, "edge"), hs, nil); got != "" {
		t.Errorf("no reach: %q", got)
	}
}

func TestWorkstationSSHConfigJump(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NIMBLE_HOME", dir)
	w := func(rel, body string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	w("nimble.yaml", "format: 2\ndomains:\n  home:\n    label: ssh\nlinks: []\n")
	w("hosts/swan.yaml", "address: swan.example.com\nreach: [grizzly]\n")
	w("hosts/grizzly.yaml", "address: 10.0.20.5\njump: swan\n")
	c, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	got := SSHConfig(c, func(label string) []string { return []string{"/k/id_" + label} }, nil, "")
	want := "Host grizzly\n  HostName 10.0.20.5\n  User debian\n  ProxyJump swan\n  IdentityFile /k/id_ssh\n  ForwardAgent yes\n  AddKeysToAgent yes\n\n" +
		"Host swan\n  HostName swan.example.com\n  User debian\n  IdentityFile /k/id_ssh\n  ForwardAgent yes\n  AddKeysToAgent yes\n\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	// several keys: in the order given, the post-quantum key first, the old key of a handover last
	got = SSHConfig(c, func(label string) []string {
		return []string{"/k/pq_" + label, "/k/id_" + label, "/k/id_" + label + ".old"}
	}, nil, "")
	if !strings.Contains(got, "Host swan\n  HostName swan.example.com\n  User debian\n  IdentityFile /k/pq_ssh\n  IdentityFile /k/id_ssh\n  IdentityFile /k/id_ssh.old\n") {
		t.Errorf("several keys:\n%s", got)
	}
}

// A host with an fqdn that a CA vouches for is checked by its certificate alone, on the
// workstation and on a host that reaches it; a host without one, or outside the CA's
// patterns, keeps its known_hosts.
func TestCertEntries(t *testing.T) {
	ca, err := keys.ParseHostCA("@cert-authority *.example.io,!test.example.io ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl CA")
	if err != nil {
		t.Fatal(err)
	}
	hs := lab()
	hs[1].FQDN = "grizzly.example.io" // grizzly
	swan := find(hs, "swan")
	swan.FQDN = "test.example.io" // excluded by the CA
	got := HostSSHConfig(swan, hs, []keys.HostCA{ca})
	want := "Host grizzly\n  HostName 10.0.20.5\n  User debian\n" +
		"  HostKeyAlias grizzly.example.io\n  UserKnownHostsFile ~/.nimble/cache/known_hosts\n  StrictHostKeyChecking yes\n  ForwardAgent yes\n\n"
	if got != want {
		t.Errorf("swan:\n%s\nwant:\n%s", got, want)
	}
	if got := HostSSHConfig(swan, hs, nil); strings.Contains(got, "HostKeyAlias") {
		t.Errorf("no CA:\n%s", got)
	}

	dir := t.TempDir()
	t.Setenv("NIMBLE_HOME", dir)
	os.MkdirAll(filepath.Join(dir, "hosts"), 0o755)
	os.WriteFile(filepath.Join(dir, "nimble.yaml"), []byte("format: 2\ndomains:\n  home:\n    label: ssh\nlinks: []\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "hosts", "grizzly.yaml"), []byte("address: 10.0.20.5\njump: swan\nfqdn: grizzly.example.io\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "hosts", "swan.yaml"), []byte("address: swan.example.com\nfqdn: test.example.io\n"), 0o644)
	c, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	got = SSHConfig(c, func(string) []string { return nil }, []keys.HostCA{ca}, "/w/known_hosts")
	if !strings.Contains(got, "Host grizzly\n  HostName 10.0.20.5\n  User debian\n  ProxyJump swan\n  HostKeyAlias grizzly.example.io\n  UserKnownHostsFile /w/known_hosts\n  StrictHostKeyChecking yes\n") ||
		strings.Count(got, "HostKeyAlias") != 1 {
		t.Errorf("workstation:\n%s", got)
	}
}

func TestYubikeyConfig(t *testing.T) {
	got := yubikeyConfig("/usr/bin/ssh", []string{"/tmp/y/id_new", "/tmp/y/id_old"})
	for _, w := range []string{"IdentitiesOnly yes\n", "SecurityKeyProvider internal\n", "IdentityFile /tmp/y/id_new\nIdentityFile /tmp/y/id_old\n",
		"/.ssh/config\nInclude /etc/ssh/ssh_config\n"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	// the backup key comes before the Include: ssh takes the first value it finds
	if strings.Index(got, "IdentitiesOnly") > strings.Index(got, "Include") {
		t.Errorf("order:\n%s", got)
	}
}
