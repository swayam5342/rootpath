package collect

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
)

// labModes are what git cannot store: it keeps only the executable bit.
var labModes = map[string]os.FileMode{
	"opt/report/run.sh":  0o777,                 // a cron script anyone can edit
	"usr/local/bin/find": os.ModeSetuid | 0o755, // SUID root
}

// copyLab copies a lab in testdata into a temp folder with plain 755 and 644
// modes, so results do not depend on the checkout: WSL's /mnt/c shows every
// file as 777.
func copyLab(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", name)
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
	root := copyLab(t, "lab")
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
	h := &Host{Name: "web-01", Root: copyLab(t, "lab"), G: graph.New()}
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

// TestLabReachesAWS pins the README's AWS demo: web-01 is instance
// i-0abc1234def567890, whose role may assume deploy, which is AWS admin.
func TestLabReachesAWS(t *testing.T) {
	h := &Host{Name: "web-01", Root: copyLab(t, "lab"), G: graph.New()}
	must(t, h.Run())
	var buf bytes.Buffer
	must(t, scan.Write(&buf, h.ScanFile(time.Unix(0, 0))))
	web := filepath.Join(t.TempDir(), "web-01.json")
	must(t, os.WriteFile(web, buf.Bytes(), 0o644))
	g, warnings, err := scan.Load([]string{web, filepath.Join("..", "..", "testdata", "aws-lab.json")})
	must(t, err)
	admin := graph.ID(graph.AWSAdmin, "111111111111", "admin")
	path, cost, ok := g.CheapestPath(h.userID("intern"), g.Roots())
	if !ok || cost != 2 || len(path) != 5 || path[len(path)-1].To != admin || path[1].Type != "OnInstance" {
		t.Fatalf("ok=%v cost=%d path=%v warnings=%v", ok, cost, path, warnings)
	}
}

// TestLabLinksHosts pins the README's many-host demo: dev's key on web-01,
// which anyone can read, opens deploy on db-01, who may sudo anything.
func TestLabLinksHosts(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for _, lab := range []struct{ name, host string }{{"lab", "web-01"}, {"lab-db", "db-01"}} {
		h := &Host{Name: lab.host, Root: copyLab(t, lab.name), G: graph.New()}
		must(t, h.Run())
		var buf bytes.Buffer
		must(t, scan.Write(&buf, h.ScanFile(time.Unix(0, 0))))
		p := filepath.Join(dir, lab.host+".json")
		must(t, os.WriteFile(p, buf.Bytes(), 0o644))
		files = append(files, p)
	}
	g, _, err := scan.Load(files)
	must(t, err)
	path, cost, ok := g.CheapestPath(graph.ID(graph.User, "web-01", "intern"), g.Roots())
	if !ok || cost != 2 || len(path) != 4 || path[len(path)-1].To != graph.ID(graph.User, "db-01", "root") {
		t.Fatalf("ok=%v cost=%d path=%v", ok, cost, path)
	}
	if link := path[2]; link.Type != "LogsInAs" || link.To != graph.ID(graph.User, "db-01", "deploy") {
		t.Fatalf("link=%+v", link)
	}
}
