package collect

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/swayam5342/rootpath/internal/graph"
)

const passwd = `root:x:0:0::/root:/bin/bash
dev:x:1001:1001::/home/dev:/bin/bash
ops:x:1002:1002::/home/ops:/bin/bash
guest:x:1003:1003::/home/guest:/bin/bash
`

const groups = `root:x:0:
dev:x:1001:
ops:x:1002:
guest:x:1003:
admins:x:2000:ops
`

// newHost builds a fake filesystem, so tests never touch the real one.
func newHost(t *testing.T, sudoers string) *Host {
	t.Helper()
	return newHostWith(t, groups, sudoers)
}

func newHostWith(t *testing.T, groups, sudoers string) *Host {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"passwd": passwd, "group": groups, "sudoers": sudoers} {
		if err := os.WriteFile(filepath.Join(dir, "etc", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := &Host{Name: "web-01", Root: dir, G: graph.New()}
	if err := h.Run(); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *Host) toRoot(user string) ([]graph.Edge, int, bool) {
	return h.G.ShortestPath(h.userID(user), h.userID("root"))
}

func TestSudoChainsThroughAnotherUser(t *testing.T) {
	h := newHost(t, "dev ALL=(ops) NOPASSWD: /usr/bin/python3.12\n%admins ALL=(ALL:ALL) NOPASSWD: ALL\n")
	path, cost, ok := h.toRoot("dev")
	if !ok || cost != 2 || len(path) != 3 { // dev -> ops -> admins -> root
		t.Fatalf("path=%+v cost=%d ok=%v", path, cost, ok)
	}
	if _, _, ok := h.toRoot("guest"); ok {
		t.Fatal("guest must not reach root")
	}
}

func TestSudoRules(t *testing.T) {
	tests := []struct {
		name, sudoers string
		reach         bool
		cost          int
	}{
		{"no password", "dev ALL=(ALL) NOPASSWD: ALL", true, costEasy},
		{"password needed", "dev ALL=(ALL) ALL", true, costPassword},
		{"default run-as is root", "dev ALL=NOPASSWD: /usr/bin/vim", true, costEasy},
		{"tag carries over", "dev ALL=NOPASSWD: /bin/ls, /usr/bin/find", true, costEasy},
		{"PASSWD resets tag", "dev ALL=NOPASSWD: /bin/ls, PASSWD: /usr/bin/find", true, costPassword},
		{"arguments need review", "dev ALL=NOPASSWD: /usr/bin/vim /etc/motd", true, costEasy + costPossible},
		{"deny list needs review", "dev ALL=NOPASSWD: ALL, !/bin/su", true, costEasy + costPossible},
		{"user list", "guest, dev ALL=(ALL) NOPASSWD: ALL", true, costEasy},
		{"line continuation", "dev ALL=(ALL) \\\n NOPASSWD: ALL", true, costEasy},
		{"harmless command", "dev ALL=NOPASSWD: /bin/ls", false, 0},
		{"other host", "dev db-01=(ALL) NOPASSWD: ALL", false, 0},
		{"root excluded", "dev ALL=(ALL, !root) NOPASSWD: ALL", false, 0},
		{"comment", "# dev ALL=(ALL) NOPASSWD: ALL", false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, cost, ok := newHost(t, tt.sudoers+"\n").toRoot("dev")
			if ok != tt.reach || cost != tt.cost {
				t.Fatalf("reach=%v cost=%d, want %v %d", ok, cost, tt.reach, tt.cost)
			}
		})
	}
}

func TestSudoWritableScript(t *testing.T) {
	h := newHost(t, "")
	script := filepath.Join(h.Root, "backup.sh")
	if err := os.WriteFile(script, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0o777); err != nil { // avoid umask
		t.Fatal(err)
	}
	h.addSudoRule(sudoRule{principal: "dev", target: "root", command: "/backup.sh", noPasswd: true, pinned: true})
	if _, _, ok := h.toRoot("dev"); ok {
		t.Fatal("a digest-pinned script cannot be edited usefully")
	}
	h.addSudoRule(sudoRule{principal: "dev", target: "root", command: "/backup.sh", noPasswd: true})
	if _, _, ok := h.toRoot("dev"); !ok {
		t.Fatal("writable script not detected")
	}
}

func TestSudoAliases(t *testing.T) {
	tests := []struct {
		name, sudoers string
		user          string
		reach         bool
		cost          int
		warnings      int
	}{
		{"user alias", "User_Alias ADMINS = dev\nADMINS ALL=(ALL) NOPASSWD: ALL", "dev", true, costEasy, 0},
		{"nested user alias", "User_Alias A = dev\nUser_Alias B = A, guest\nB ALL=(ALL) NOPASSWD: ALL", "dev", true, costEasy, 0},
		{"group in user alias", "User_Alias OPS = %admins\nOPS ALL=(ALL) NOPASSWD: ALL", "ops", true, costEasy, 0},
		{"two aliases on one line", "User_Alias X = guest : Y = dev\nY ALL=(ALL) NOPASSWD: ALL", "dev", true, costEasy, 0},
		{"used before defined", "ADMINS ALL=(ALL) NOPASSWD: ALL\nUser_Alias ADMINS = dev", "dev", true, costEasy, 0},
		{"host alias, this host", "Host_Alias WEB = web-01, web-02\ndev WEB=(ALL) NOPASSWD: ALL", "dev", true, costEasy, 0},
		{"host alias, other host", "Host_Alias DB = db-01\ndev DB=(ALL) NOPASSWD: ALL", "dev", false, 0, 1},
		{"host excluded", "dev ALL, !web-01=(ALL) NOPASSWD: ALL", "dev", false, 0, 1},
		{"runas alias", "Runas_Alias OP = ops\ndev ALL=(OP) NOPASSWD: /usr/bin/vim\n%admins ALL=(ALL) NOPASSWD: ALL", "dev", true, 2, 0},
		{"command alias", "Cmnd_Alias EDIT = /usr/bin/vim, /bin/ls\ndev ALL=NOPASSWD: EDIT", "dev", true, costEasy, 0},
		{"harmless command alias", "Cmnd_Alias LS = /bin/ls\ndev ALL=NOPASSWD: LS", "dev", false, 0, 0},
		{"negated command alias", "Cmnd_Alias SU = /bin/su\ndev ALL=NOPASSWD: ALL, !SU", "dev", true, costEasy + costPossible, 0},
		{"undefined alias", "NOBODY ALL=(ALL) NOPASSWD: ALL", "dev", false, 0, 1},
		{"alias loop", "User_Alias A = B\nUser_Alias B = A\nA ALL=(ALL) NOPASSWD: ALL", "dev", false, 0, 1},
		{"negated user warns", "dev, !guest ALL=(ALL) NOPASSWD: ALL", "dev", true, costEasy, 1},
		{"digest in command alias", "Cmnd_Alias D = /bin/ls, sha224:0GomF8mNN3wlDt1HD9XldjJ3SNgpFdbjO1+NsQ== /usr/bin/vim\ndev ALL=NOPASSWD: D", "dev", true, costEasy, 0},
		{"digest in rule", "dev ALL=NOPASSWD: sha256:YWJj /usr/bin/vim", "dev", true, costEasy, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, tt.sudoers+"\n")
			_, cost, ok := h.toRoot(tt.user)
			if ok != tt.reach || cost != tt.cost || len(h.Warnings) != tt.warnings {
				t.Fatalf("reach=%v cost=%d warnings=%v, want %v %d %d", ok, cost, h.Warnings, tt.reach, tt.cost, tt.warnings)
			}
		})
	}
}

func TestSudoAliasAcrossFiles(t *testing.T) {
	root := newHost(t, "User_Alias ADMINS = dev\n").Root
	must(t, os.MkdirAll(filepath.Join(root, "etc", "sudoers.d"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "etc", "sudoers.d", "admins"), []byte("ADMINS ALL=(ALL) NOPASSWD: ALL\n"), 0o644))
	h := &Host{Name: "web-01", Root: root, G: graph.New()}
	must(t, h.Run())
	if _, _, ok := h.toRoot("dev"); !ok {
		t.Fatalf("alias from /etc/sudoers not applied in sudoers.d; warnings %v", h.Warnings)
	}
}

func TestSUID(t *testing.T) {
	suid := os.ModeSetuid
	tests := []struct {
		name, path string
		mode       os.FileMode
		gid        int
		user       string
		reach      bool
		cost       int
	}{
		{"shell capable", "/usr/bin/find", suid | 0o755, 0, "guest", true, costEasy},
		{"unknown file", "/opt/helper", suid | 0o755, 0, "guest", true, costEasy + costPossible},
		{"standard file", "/usr/bin/passwd", suid | 0o755, 0, "guest", false, 0},
		{"group only, member", "/usr/bin/find", suid | 0o750, 2000, "ops", true, costEasy},
		{"group only, outsider", "/usr/bin/find", suid | 0o750, 2000, "guest", false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "")
			h.addSUID(tt.path, tt.mode, 0, tt.gid)
			_, cost, ok := h.toRoot(tt.user)
			if ok != tt.reach || cost != tt.cost {
				t.Fatalf("reach=%v cost=%d, want %v %d", ok, cost, tt.reach, tt.cost)
			}
		})
	}
}

const dockerGroups = groups + "docker:x:999:dev\n"

// The socket's group decides who gets in, whatever that group is called.
func TestDockerSocketModes(t *testing.T) {
	sock := os.ModeSocket
	tests := []struct {
		name  string
		mode  os.FileMode
		gid   int
		user  string
		reach bool
		cost  int
	}{
		{"group writable, member", sock | 0o660, 2000, "ops", true, costEasy},
		{"group writable, outsider", sock | 0o660, 2000, "guest", false, 0},
		{"world writable", sock | 0o666, 0, "guest", true, costEasy},
		{"root only", sock | 0o600, 2000, "ops", false, 0},
		{"unknown group", sock | 0o660, 4242, "ops", false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "")
			h.addDocker("/run/docker.sock", tt.mode, tt.gid, true)
			_, cost, ok := h.toRoot(tt.user)
			if ok != tt.reach || cost != tt.cost {
				t.Fatalf("reach=%v cost=%d, want %v %d", ok, cost, tt.reach, tt.cost)
			}
		})
	}
}

func TestDockerGroupWithoutSocket(t *testing.T) {
	h := newHostWith(t, dockerGroups, "") // the fake root has no /run/docker.sock
	if _, cost, ok := h.toRoot("dev"); !ok || cost != costEasy+costPossible {
		t.Fatalf("dev: reach=%v cost=%d, want Possible edge", ok, cost)
	}
	if _, _, ok := h.toRoot("guest"); ok {
		t.Fatal("guest is not in docker and must not reach root")
	}
}

// A real socket on disk is the evidence: once found, it decides alone.
func TestDockerSocketOnDisk(t *testing.T) {
	tests := []struct {
		name  string
		perm  os.FileMode
		user  string
		reach bool
	}{
		{"world writable", 0o666, "guest", true},
		{"root only beats group name", 0o600, "dev", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := newHostWith(t, dockerGroups, "").Root
			path := filepath.Join(root, "run", "docker.sock")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if err := os.Chmod(path, tt.perm); err != nil {
				t.Fatal(err)
			}
			h := &Host{Name: "web-01", Root: root, G: graph.New()}
			if err := h.Run(); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := h.toRoot(tt.user); ok != tt.reach {
				t.Fatalf("reach=%v, want %v; warnings %v", ok, tt.reach, h.Warnings)
			}
		})
	}
}
