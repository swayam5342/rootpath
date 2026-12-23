package collect

import (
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
	h.addSudoRule(sudoRule{principal: "dev", target: "root", command: "/backup.sh", noPasswd: true})
	if _, _, ok := h.toRoot("dev"); !ok {
		t.Fatal("writable script not detected")
	}
}

func TestAliasesAreReportedNotIgnored(t *testing.T) {
	h := newHost(t, "User_Alias ADMINS = dev\nADMINS ALL=(ALL) ALL\n")
	if len(h.Warnings) != 2 {
		t.Fatalf("want 2 warnings, got %v", h.Warnings)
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
