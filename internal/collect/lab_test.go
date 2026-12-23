package collect

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/swayam5342/rootpath/internal/graph"
)

// labModes are what git cannot store: it keeps only the executable bit.
var labModes = map[string]os.FileMode{
	"opt/report/run.sh":  0o777,                 // a cron script anyone can edit
	"usr/local/bin/find": os.ModeSetuid | 0o755, // SUID root
}

// copyLab copies testdata/lab into a temp folder with plain 755 and 644
// modes, so results do not depend on the checkout: WSL's /mnt/c shows every
// file as 777.
func copyLab(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", "lab")
	dst := t.TempDir()
	must(t, filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		if d.IsDir() {
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
			return os.Chmod(out, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, data, 0o644); err != nil {
			return err
		}
		return os.Chmod(out, 0o644)
	}))
	return dst
}

// setUpLab applies labModes and makes root the owner of the lab files, as on
// a real host. A test cannot chown to the real root, so root takes the
// test's own UID and GID instead.
func setUpLab(t *testing.T, root string) {
	t.Helper()
	replace := func(file, old, new string) {
		p := filepath.Join(root, "etc", file)
		data, err := os.ReadFile(p)
		must(t, err)
		must(t, os.WriteFile(p, []byte(strings.Replace(string(data), old, new, 1)), 0o644))
	}
	uid, gid := os.Getuid(), os.Getgid()
	replace("passwd", "root:x:0:0:", fmt.Sprintf("root:x:%d:%d:", uid, gid))
	replace("group", "root:x:0:", fmt.Sprintf("root:x:%d:", gid))
	for p, mode := range labModes {
		must(t, os.Chmod(filepath.Join(root, p), mode))
	}
}

func hasEdge(g *graph.Graph, typ, from, to string) bool {
	for _, e := range g.Edges() {
		if e.Type == typ && e.From == from && e.To == to {
			return true
		}
	}
	return false
}

// TestLabCoversEveryCheck fails when a check is added to Checks without a
// matching case in the lab.
func TestLabCoversEveryCheck(t *testing.T) {
	root := copyLab(t)
	setUpLab(t, root)
	h := &Host{Name: "web-01", Root: root, G: graph.New()}
	must(t, h.Run())

	file := func(p string) string { return graph.ID(graph.File, h.Name, p) }
	key := file("/home/dev/.ssh/id_ed25519")
	want := []struct{ check, typ, from, to string }{
		{"sudo", "CanSudo", h.userID("dev"), h.userID("ops")},
		{"sudo", "CanSudo", h.groupID("admins"), h.userID("root")},
		{"suid", "RunsAs", file("/usr/local/bin/find"), h.userID("root")},
		{"docker", "CanUseDocker", h.groupID("docker"), h.userID("root")},
		{"cron", "CanEditCronJob", h.groupID(everyone), h.userID("www-data")},
		{"ssh", "CanRead", h.groupID(everyone), key},
		{"ssh", "LogsInAs", key, h.userID("dev")},
	}
	covered := map[string]bool{}
	for _, w := range want {
		covered[w.check] = true
		if !hasEdge(h.G, w.typ, w.from, w.to) {
			t.Errorf("%s: no %s edge %s -> %s", w.check, w.typ, w.from, w.to)
		}
	}
	for _, c := range Checks {
		if !covered[c.Name] {
			t.Errorf("check %q has no case in testdata/lab", c.Name)
		}
	}
	if len(h.Warnings) != 0 {
		t.Errorf("the lab should scan cleanly, got %v", h.Warnings)
	}
}

// TestLabDemo pins the README demos, run on the lab as checked out.
func TestLabDemo(t *testing.T) {
	h := &Host{Name: "web-01", Root: copyLab(t), G: graph.New()}
	must(t, h.Run())
	tests := []struct {
		user        string
		steps, cost int
	}{
		{"dev", 3, 2},    // sudo vim as ops, ops is in admins, admins may sudo
		{"intern", 6, 3}, // dev's key is readable, then the same sudo chain
	}
	for _, tt := range tests {
		if path, cost, ok := h.toRoot(tt.user); !ok || len(path) != tt.steps || cost != tt.cost {
			t.Errorf("%s: %d steps, cost %d, found %v; want %d steps, cost %d", tt.user, len(path), cost, ok, tt.steps, tt.cost)
		}
	}
}
