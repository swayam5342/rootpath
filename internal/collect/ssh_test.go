package collect

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
)

// ed25519Wire builds the public key blob by hand, apart from sshPublicKey.
func ed25519Wire(pub ed25519.PublicKey) []byte {
	return append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), pub...)
}

// openSSHKeyFile writes the openssh-key-v1 layout up to the public key. The
// private part is filler, since the scanner never reads it.
func openSSHKeyFile(pub []byte, cipher string) []byte {
	var b []byte
	put := func(s string) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	kdf := "none"
	if cipher != "none" {
		kdf = "bcrypt"
	}
	b = append(b, "openssh-key-v1\x00"...)
	put(cipher)
	put(kdf)
	put("")
	b = binary.BigEndian.AppendUint32(b, 1)
	put(string(pub))
	put("filler")
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b})
}

func newEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	return pub, priv
}

func TestKeyFingerprint(t *testing.T) {
	pub, priv := newEd25519(t)
	want := fingerprint(ed25519Wire(pub))
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	must(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	ecDER, err := x509.MarshalECPrivateKey(ec)
	must(t, err)

	tests := []struct {
		name      string
		data      []byte
		fp        string // "" means any fingerprint
		encrypted bool
		fails     bool
	}{
		{"openssh", openSSHKeyFile(ed25519Wire(pub), "none"), want, false, false},
		{"openssh with passphrase", openSSHKeyFile(ed25519Wire(pub), "aes256-ctr"), want, true, false},
		{"pkcs8 same key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), want, false, false},
		{"ec pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}), "", false, false},
		{"encrypted pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte{1}}), "", true, true},
		{"dsa", pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte{1}}), "", false, true},
		{"truncated openssh", pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("openssh-key-v1\x00\x00")}), "", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp, encrypted, err := keyFingerprint(tt.data)
			if (err != nil) != tt.fails || encrypted != tt.encrypted || (tt.fp != "" && fp != tt.fp) || (!tt.fails && fp == "") {
				t.Fatalf("fp=%q encrypted=%v err=%v", fp, encrypted, err)
			}
		})
	}
}

func TestParseAuthorizedKeys(t *testing.T) {
	pub, _ := newEd25519(t)
	b64 := base64.StdEncoding.EncodeToString(ed25519Wire(pub))
	text := "ssh-ed25519 " + b64 + " dev@laptop\n" +
		`from="10.0.0.0/8",command="/bin/true" ssh-ed25519 ` + b64 + "\n" +
		"# a comment\n" +
		"not a key\n"
	keys, warnings := parseAuthorizedKeys(text, "root", "/root/.ssh/authorized_keys")
	want := fingerprint(ed25519Wire(pub))
	if len(keys) != 2 || len(warnings) != 1 || keys[0].Fingerprint != want || keys[0].Restricted || !keys[1].Restricted || keys[0].User != "root" {
		t.Fatalf("keys=%+v warnings=%v", keys, warnings)
	}
}

func TestSSHKeyReaders(t *testing.T) {
	open := perm{os.ModeDir | 0o755, 0, 0}
	tests := []struct {
		name                  string
		key                   perm
		dirs                  []perm
		encrypted, restricted bool
		user                  string
		reach                 bool
		cost                  int
	}{
		{"world readable", perm{0o644, 1001, 1001}, []perm{open, open}, false, false, "guest", true, costEasy},
		{"private folder", perm{0o644, 1001, 1001}, []perm{{os.ModeDir | 0o700, 1001, 1001}, open}, false, false, "guest", false, 0},
		{"group readable, member", perm{0o640, 0, 2000}, []perm{open}, false, false, "ops", true, costEasy},
		{"group readable, outsider", perm{0o640, 0, 2000}, []perm{open}, false, false, "guest", false, 0},
		{"group folder", perm{0o640, 0, 2000}, []perm{{os.ModeDir | 0o750, 0, 2000}}, false, false, "ops", true, costEasy},
		{"owner holds a key for root", perm{0o600, 1002, 1002}, []perm{{os.ModeDir | 0o700, 1002, 1002}, open}, false, false, "ops", true, costEasy},
		{"passphrase", perm{0o644, 1001, 1001}, []perm{open}, true, false, "guest", true, costEasy + costPossible},
		{"restricted login", perm{0o644, 1001, 1001}, []perm{open}, false, true, "guest", true, costEasy + costPossible},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "")
			opens := map[string][]scan.Login{"SHA256:x": {{User: "root", Fingerprint: "SHA256:x", Source: "/root/.ssh/authorized_keys", Restricted: tt.restricted}}}
			h.addSSHKey("/home/dev/.ssh/id_ed25519", "SHA256:x", tt.encrypted, tt.key, tt.dirs, opens)
			_, cost, ok := h.toRoot(tt.user)
			if ok != tt.reach || cost != tt.cost {
				t.Fatalf("reach=%v cost=%d, want %v %d", ok, cost, tt.reach, tt.cost)
			}
		})
	}
}

// A key that opens nothing here is kept, with its readers and root, so
// analyze can link it to another host.
func TestSSHKeyForAnotherHost(t *testing.T) {
	h := newHost(t, "")
	h.addSSHKey("/home/dev/.ssh/id_ed25519", "SHA256:x", false, perm{0o644, 1001, 1001}, []perm{{os.ModeDir | 0o755, 0, 0}}, nil)
	file := graph.ID(graph.File, h.Name, "/home/dev/.ssh/id_ed25519")
	if len(h.Keys) != 1 || h.Keys[0].Fingerprint != "SHA256:x" || h.Keys[0].Path != "/home/dev/.ssh/id_ed25519" {
		t.Fatalf("keys=%+v", h.Keys)
	}
	if !hasEdge(h.G, "CanRead", h.groupID(everyone), file) || !hasEdge(h.G, "CanRead", h.userID("root"), file) {
		t.Fatalf("readers missing: %v", h.G.Edges())
	}
	if _, _, ok := h.toRoot("guest"); ok {
		t.Fatal("a key that opens nothing here must not reach root here")
	}
}

// Files on disk are owned by whoever runs the test, so these only ask
// whether guest, who owns nothing, gets in.
func TestSSHOnDisk(t *testing.T) {
	tests := []struct {
		name            string
		sshDir, keyMode os.FileMode
		reach           bool
	}{
		{"readable key in open folder", 0o755, 0o644, true},
		{"readable key in private folder", 0o700, 0o644, false},
		{"private key", 0o755, 0o600, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pub, _ := newEd25519(t)
			root := newHost(t, "").Root
			write := func(p string, body []byte, mode os.FileMode) {
				full := filepath.Join(root, p)
				must(t, os.MkdirAll(filepath.Dir(full), 0o755))
				must(t, os.WriteFile(full, body, 0o600))
				must(t, os.Chmod(full, mode))
			}
			write("/root/.ssh/authorized_keys", []byte("ssh-ed25519 "+base64.StdEncoding.EncodeToString(ed25519Wire(pub))+"\n"), 0o600)
			write("/home/dev/.ssh/id_ed25519", openSSHKeyFile(ed25519Wire(pub), "none"), tt.keyMode)
			for dir, mode := range map[string]os.FileMode{"/": 0o755, "/home": 0o755, "/home/dev": 0o755, "/home/dev/.ssh": tt.sshDir} {
				must(t, os.Chmod(filepath.Join(root, dir), mode))
			}
			h := &Host{Name: "web-01", Root: root, G: graph.New()}
			must(t, h.Run())
			if _, _, ok := h.toRoot("guest"); ok != tt.reach {
				t.Fatalf("reach=%v, want %v; warnings %v", ok, tt.reach, h.Warnings)
			}
		})
	}
}
