package collect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
)

// perm is the mode and owner of a file or folder.
type perm struct {
	mode     os.FileMode
	uid, gid int
}

// sshPublicFiles live in ~/.ssh but hold no private key.
var sshPublicFiles = map[string]bool{
	"authorized_keys": true, "authorized_keys2": true, "known_hosts": true, "known_hosts.old": true, "config": true,
}

// checkSSH finds private keys, who can read them, and the accounts whose
// authorized_keys accept them. Keys are read only to compute a fingerprint:
// nothing but the path and fingerprint is kept. Keys and logins are also
// saved in h.Keys and h.Logins, so analyze can link hosts.
func checkSSH(h *Host) error {
	opens := map[string][]scan.Login{} // fingerprint -> logins it allows
	var keys []string
	seen := map[string]bool{}
	for _, u := range h.users {
		if u.home == "" {
			continue
		}
		dir := filepath.Join(u.home, ".ssh")
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(dir, name)
			data, err := os.ReadFile(h.path(p))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				h.warn("ssh: cannot read %s; run as root to include it", p)
				continue
			}
			found, warnings := parseAuthorizedKeys(string(data), u.name, p)
			for _, w := range warnings {
				h.warn("ssh: %s", w)
			}
			for _, a := range found {
				opens[a.Fingerprint] = append(opens[a.Fingerprint], a)
			}
			h.Logins = append(h.Logins, found...)
		}
		if seen[dir] { // accounts can share a home
			continue
		}
		seen[dir] = true
		entries, err := os.ReadDir(h.path(dir))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.warn("ssh: cannot read %s; run as root to include it", dir)
			continue
		}
		for _, e := range entries {
			if e.Type().IsRegular() && !sshPublicFiles[e.Name()] && !strings.HasSuffix(e.Name(), ".pub") {
				keys = append(keys, filepath.Join(dir, e.Name()))
			}
		}
	}
	for _, p := range keys {
		h.readSSHKey(p, opens)
	}
	return nil
}

// readSSHKey reads one candidate file and the folders above it.
func (h *Host) readSSHKey(path string, opens map[string][]scan.Login) {
	data, err := os.ReadFile(h.path(path))
	if err != nil {
		h.warn("ssh: cannot read %s; run as root to include it", path)
		return
	}
	first, _, _ := bytes.Cut(bytes.TrimSpace(data), []byte("\n"))
	if !bytes.HasPrefix(first, []byte("-----BEGIN ")) || !bytes.Contains(first, []byte("PRIVATE KEY")) {
		return // not a private key
	}
	fp, encrypted, err := keyFingerprint(data)
	if err != nil {
		h.warn("ssh: %s: %v", path, err)
		return
	}
	var key perm
	var dirs []perm
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Stat(h.path(p))
		if err != nil {
			h.warn("ssh: cannot read %s: %v", p, err)
			return
		}
		uid, gid, ok := owner(fi)
		if !ok {
			return
		}
		if p == path {
			key = perm{fi.Mode(), uid, gid}
		} else {
			dirs = append(dirs, perm{fi.Mode(), uid, gid})
		}
		if p == "/" {
			break
		}
	}
	h.addSSHKey(path, fp, encrypted, key, dirs, opens)
}

// addSSHKey links whoever can read a key to the accounts it logs in to. It
// takes modes and owners, not files, so tests need no chown. Every key is
// kept, even one that opens nothing here: it may open another host.
func (h *Host) addSSHKey(path, fp string, encrypted bool, key perm, dirs []perm, opens map[string][]scan.Login) {
	h.Keys = append(h.Keys, scan.Key{Path: path, Fingerprint: fp, Encrypted: encrypted})
	file := h.G.AddNode(graph.File, h.Name, path)
	// Root reads every file. That adds nothing on this host, but root here may
	// hold the way into another one.
	h.edge(graph.Edge{From: h.userID("root"), To: file, Type: "CanRead", Cost: costFree, Technique: "T1552.004",
		Why: "root can read every file, including private key " + path + " (" + fp + ")"})
	ids, names := h.keyReaders(path, key, dirs)
	for i, from := range ids {
		e := graph.Edge{From: from, To: file, Type: "CanRead", Cost: costFree, Technique: "T1552.004",
			Why: names[i] + " can read private key " + path + " (" + fp + ")"}
		if key.mode&0o044 != 0 {
			e.Fix = "chmod 600 " + path
		}
		h.edge(e)
	}
	for _, a := range opens[fp] {
		why := "the key is in " + a.Source
		if encrypted {
			why += "; it needs its passphrase"
		}
		if a.Restricted {
			why += "; options on that line restrict it"
		}
		h.edge(graph.Edge{From: file, To: h.userID(a.User), Type: "LogsInAs", Cost: costEasy,
			Possible: encrypted || a.Restricted, Why: why, Fix: "Remove " + fp + " from " + a.Source,
			Technique: "T1021.004"})
	}
}

// keyReaders lists who can read a file and get to it through every folder
// above it: everyone, the file's group, and its owner, who can always chmod.
func (h *Host) keyReaders(path string, key perm, dirs []perm) (ids, names []string) {
	enter := func(ok func(d perm) bool) bool {
		for _, d := range dirs {
			if d.mode&0o001 == 0 && !ok(d) {
				return false
			}
		}
		return true
	}
	if key.mode&0o004 != 0 && enter(func(perm) bool { return false }) {
		ids, names = append(ids, h.groupID(everyone)), append(names, "everyone")
	}
	if key.mode&0o040 != 0 && enter(func(d perm) bool { return d.mode&0o010 != 0 && d.gid == key.gid }) {
		if name, ok := h.groupByGID(key.gid); ok {
			ids, names = append(ids, h.groupID(name)), append(names, "group "+name)
		} else {
			h.warn("ssh: %s belongs to unknown GID %d", path, key.gid)
		}
	}
	// shortcut: an owner who gets into a folder only through its group bits is missed, add if it shows up.
	name, ok := h.userByUID(key.uid)
	switch {
	case !ok:
		h.warn("ssh: %s is owned by unknown UID %d", path, key.uid)
	case name != "root" && enter(func(d perm) bool { return d.uid == key.uid }):
		ids, names = append(ids, h.userID(name)), append(names, name)
	}
	return ids, names
}

// parseAuthorizedKeys reads "[options] type base64 [comment]" lines.
func parseAuthorizedKeys(text, user, source string) (keys []scan.Login, warnings []string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		i := slices.IndexFunc(f, func(s string) bool {
			return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") || strings.HasPrefix(s, "sk-")
		})
		var blob []byte
		err := errors.New("no key type")
		if i >= 0 && i+1 < len(f) {
			blob, err = base64.StdEncoding.DecodeString(f[i+1])
		}
		if err != nil {
			warnings = append(warnings, source+": skipped a line that is not a key")
			continue
		}
		keys = append(keys, scan.Login{User: user, Fingerprint: fingerprint(blob), Source: source, Restricted: i > 0})
	}
	return keys, warnings
}

// fingerprint matches what ssh-keygen -l prints for a public key blob.
func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// keyFingerprint finds the public half of a private key file.
func keyFingerprint(data []byte) (fp string, encrypted bool, err error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return "", false, errors.New("unreadable private key")
	}
	if block.Type == "OPENSSH PRIVATE KEY" {
		return openSSHFingerprint(block.Bytes)
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["Proc-Type"] == "4,ENCRYPTED" {
		return "", true, errors.New("encrypted PEM key: its account cannot be found without the passphrase")
	}
	var priv any
	switch block.Type {
	case "RSA PRIVATE KEY":
		priv, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		priv, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		priv, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return "", false, fmt.Errorf("%s keys are not supported", block.Type)
	}
	if err != nil {
		return "", false, err
	}
	blob, err := sshPublicKey(priv)
	if err != nil {
		return "", false, err
	}
	return fingerprint(blob), false, nil
}

// openSSHFingerprint reads the openssh-key-v1 format, which stores the public
// key unencrypted ahead of the private part, so no passphrase is needed.
func openSSHFingerprint(b []byte) (fp string, encrypted bool, err error) {
	bad := errors.New("malformed OpenSSH private key")
	b, ok := bytes.CutPrefix(b, []byte("openssh-key-v1\x00"))
	if !ok {
		return "", false, bad
	}
	var cipher, pub []byte
	if cipher, b, ok = sshString(b); !ok {
		return "", false, bad
	}
	for range 2 { // KDF name and options
		if _, b, ok = sshString(b); !ok {
			return "", false, bad
		}
	}
	if len(b) < 4 {
		return "", false, bad
	}
	// shortcut: only the first key of a multi-key file is read, upgrade if such files turn up.
	if pub, _, ok = sshString(b[4:]); !ok {
		return "", false, bad
	}
	return fingerprint(pub), string(cipher) != "none", nil
}

// sshString reads one length-prefixed field of the SSH wire format.
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(len(b)-4) < uint64(n) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// sshPublicKey encodes the public half of a key as authorized_keys does.
func sshPublicKey(priv any) ([]byte, error) {
	var b []byte
	put := func(s []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	mpint := func(n *big.Int) []byte {
		x := n.Bytes()
		if len(x) > 0 && x[0]&0x80 != 0 {
			x = append([]byte{0}, x...)
		}
		return x
	}
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		put([]byte("ssh-rsa"))
		put(mpint(big.NewInt(int64(k.E))))
		put(mpint(k.N))
	case *ecdsa.PrivateKey:
		curve := map[int]string{256: "nistp256", 384: "nistp384", 521: "nistp521"}[k.Curve.Params().BitSize]
		pub, err := k.PublicKey.ECDH()
		if curve == "" || err != nil {
			return nil, errors.New("unsupported ECDSA curve")
		}
		put([]byte("ecdsa-sha2-" + curve))
		put([]byte(curve))
		put(pub.Bytes())
	case ed25519.PrivateKey:
		put([]byte("ssh-ed25519"))
		put(k.Public().(ed25519.PublicKey))
	default:
		return nil, fmt.Errorf("unsupported key type %T", priv)
	}
	return b, nil
}
