package keys

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/nimblescape/nimble/seal"
)

// A renewal keeps the old post-quantum keys next to the new ones until the handover ends:
// the lists show each old key after its new one, and DropOldKeys removes only the old ones.
func TestOldPostQuantum(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := SaveDaily(DailyPath("ssh"), dailyKey(t), "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SavePQ("ssh", helperKey(t), "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SaveMLDSA44("ssh", mldsa44HelperKey(t), "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if old := OldKeys("ssh"); len(old) != 0 {
		t.Fatalf("old keys before a renewal: %v", old)
	}

	// keys of an older nimble carry no access mark: any enrolled finger opens them
	want := []string{DailyPath("ssh"), PQPath("ssh"), MLDSA44Path("ssh")}
	if got := AnyFinger("ssh"); !slices.Equal(got, want) {
		t.Errorf("any finger %v, want %v", got, want)
	}

	// the renewal: each key in use becomes the old one, a new key takes its place
	current := seal.KeyAccess{Access: seal.AccessCurrentSet}
	daily := dailyKey(t)
	daily.KeyAccess = current
	pq := helperKey(t)
	pq.KeyAccess = current
	pq44 := mldsa44HelperKey(t)
	pq44.KeyAccess = current
	for _, p := range want {
		if err := MoveKey(p, p+".old"); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveDaily(DailyPath("ssh"), daily, "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SavePQ("ssh", pq, "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SaveMLDSA44("ssh", pq44, "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if got := AnyFinger("ssh"); len(got) != 0 {
		t.Errorf("any finger after the renewal: %v", got)
	}

	// the new key of a renewal before its switch has another dot in its name: not listed
	if err := SavePQ("ssh.new", helperKey(t), "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	var pqs []string
	for _, l := range LocalPQs() {
		pqs = append(pqs, l.Path())
	}
	if want := []string{PQPath("ssh"), PQPath("ssh") + ".old"}; !slices.Equal(pqs, want) {
		t.Errorf("local post-quantum keys %v, want %v", pqs, want)
	}
	var pq44s []string
	for _, l := range LocalMLDSA44s() {
		pq44s = append(pq44s, l.Path())
	}
	if want := []string{MLDSA44Path("ssh"), MLDSA44Path("ssh") + ".old"}; !slices.Equal(pq44s, want) {
		t.Errorf("local ssh-mldsa44-ed25519 keys %v, want %v", pq44s, want)
	}
	if got, want := OldPostQuantum("ssh"), []string{PQPath("ssh") + ".old", MLDSA44Path("ssh") + ".old"}; !slices.Equal(got, want) {
		t.Errorf("old post-quantum keys %v, want %v", got, want)
	}
	if got, want := OldKeys("ssh"), []string{DailyPath("ssh") + ".old", PQPath("ssh") + ".old", MLDSA44Path("ssh") + ".old"}; !slices.Equal(got, want) {
		t.Errorf("old keys %v, want %v", got, want)
	}

	if err := DropOldKeys("ssh"); err != nil {
		t.Fatal(err)
	}
	if old := OldKeys("ssh"); len(old) != 0 {
		t.Errorf("old keys after the drop: %v", old)
	}
	for _, p := range []string{PQPath("ssh") + ".old", MLDSA44Path("ssh") + ".old"} {
		for _, suffix := range []string{".enclave", ".pub"} {
			if _, err := os.Stat(p + suffix); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s stays: %v", p+suffix, err)
			}
		}
	}
	if _, err := LoadPQ("ssh"); err != nil {
		t.Errorf("the post-quantum key in use went too: %v", err)
	}
	if _, err := LoadMLDSA44("ssh"); err != nil {
		t.Errorf("the ssh-mldsa44-ed25519 key in use went too: %v", err)
	}
}
