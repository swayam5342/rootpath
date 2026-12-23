package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/swayam5342/rootpath/internal/graph"
)

func hostGraph(t *testing.T, host string) *graph.Graph {
	t.Helper()
	g := graph.New()
	dev, root := g.AddNode(graph.User, host, "dev"), g.AddNode(graph.User, host, "root")
	if err := g.AddEdge(graph.Edge{From: dev, To: root, Type: "CanSudo", Cost: 1, Why: "test"}); err != nil {
		t.Fatal(err)
	}
	return g
}

func save(t *testing.T, dir, host string, g *graph.Graph) string {
	t.Helper()
	return saveFile(t, dir, File{Host: host, Warnings: []string{"sudo: test warning"}, Nodes: g.Nodes(), Edges: g.Edges()})
}

func saveFile(t *testing.T, dir string, f File) string {
	t.Helper()
	var buf bytes.Buffer
	f.Collected = time.Unix(0, 0)
	if err := Write(&buf, f); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, f.Host+".json")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRoundTripAndMerge(t *testing.T) {
	dir := t.TempDir()
	a, b := save(t, dir, "web-01", hostGraph(t, "web-01")), save(t, dir, "db-01", hostGraph(t, "db-01"))
	g, warnings, err := Load([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes()) != 4 || len(g.Edges()) != 2 || len(g.Roots()) != 2 {
		t.Fatalf("nodes=%v edges=%v", g.Nodes(), g.Edges())
	}
	if len(warnings) != 2 || !strings.HasPrefix(warnings[0], "web-01: sudo:") {
		t.Fatalf("host warnings must carry over, got %v", warnings)
	}
	if _, cost, ok := g.ShortestPath(graph.ID(graph.User, "db-01", "dev"), graph.ID(graph.User, "db-01", "root")); !ok || cost != 1 {
		t.Fatal("edge lost in the round trip")
	}
}

// web-01 holds a key that everyone can read; db-01's dev accepts it and may sudo.
func TestLinkHostsBySSHKey(t *testing.T) {
	const key, fp = "/home/dev/.ssh/id_ed25519", "SHA256:x"
	tests := []struct {
		name                  string
		encrypted, restricted bool
		cost                  int
	}{
		{"plain", false, false, 2},
		{"passphrase", true, false, 12},
		{"restricted line", false, true, 12},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			web := graph.New()
			intern, file := web.AddNode(graph.User, "web-01", "intern"), web.AddNode(graph.File, "web-01", key)
			web.AddNode(graph.User, "web-01", "dev")
			if err := web.AddEdge(graph.Edge{From: intern, To: file, Type: "CanRead", Why: "test"}); err != nil {
				t.Fatal(err)
			}
			a := saveFile(t, dir, File{Host: "web-01", Nodes: web.Nodes(), Edges: web.Edges(),
				Keys: []Key{{key, fp, tt.encrypted}},
				// the same key opens dev on web-01 too; collect links that, so Load must not
				Logins: []Login{{"dev", fp, "/home/dev/.ssh/authorized_keys", false}}})
			db := hostGraph(t, "db-01")
			b := saveFile(t, dir, File{Host: "db-01", Nodes: db.Nodes(), Edges: db.Edges(),
				Logins: []Login{{"dev", fp, "/home/dev/.ssh/authorized_keys", tt.restricted}}})

			g, warnings, err := Load([]string{a, b})
			if err != nil || len(warnings) != 0 {
				t.Fatalf("err=%v warnings=%v", err, warnings)
			}
			path, cost, ok := g.ShortestPath(intern, graph.ID(graph.User, "db-01", "root"))
			if !ok || cost != tt.cost || len(path) != 3 {
				t.Fatalf("ok=%v cost=%d path=%v", ok, cost, path)
			}
			link := path[1]
			if link.Type != "LogsInAs" || link.Possible != (tt.encrypted || tt.restricted) || !strings.HasSuffix(link.Fix, " on db-01") {
				t.Fatalf("link=%+v", link)
			}
			if len(g.Edges()) != 3 { // CanRead, the link, CanSudo: nothing back into web-01
				t.Fatalf("edges=%v", g.Edges())
			}
		})
	}
}

func TestLoadRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := save(t, dir, "web-01", hostGraph(t, "web-01"))

	for name, body := range map[string]string{
		"garbage":       "not json",
		"wrong version": `{"version": 99, "host": "x"}`,
		"old version":   `{"version": 1, "host": "x"}`, // has no keys, so it could not link hosts
		"no host":       `{"version": 2}`,
	} {
		if _, _, err := Load([]string{write(name+".json", body)}); err == nil {
			t.Errorf("%s: loaded without error", name)
		}
	}

	tests := []struct{ name, body string }{
		{"duplicate host", `{"version":2,"host":"web-01","nodes":[],"edges":[]}`},
		{"spoofed node id", `{"version":2,"host":"evil","nodes":[{"id":"user:web-01/root","kind":"user","host":"evil","label":"x"}]}`},
		{"unknown kind", `{"version":2,"host":"evil","nodes":[{"id":"planet:evil/x","kind":"planet","host":"evil","label":"x"}]}`},
		{"edge into another host", `{"version":2,"host":"evil","nodes":[{"id":"user:evil/a","kind":"user","host":"evil","label":"a"}],
			"edges":[{"from":"user:evil/a","to":"user:web-01/root","type":"X","cost":0}]}`},
		{"negative cost", `{"version":2,"host":"evil","nodes":[{"id":"user:evil/a","kind":"user","host":"evil","label":"a"},
			{"id":"user:evil/b","kind":"user","host":"evil","label":"b"}],"edges":[{"from":"user:evil/a","to":"user:evil/b","cost":-1}]}`},
		{"key with no file node", `{"version":2,"host":"evil","keys":[{"path":"/k","fingerprint":"SHA256:x"}]}`},
		{"login for another host's account", `{"version":2,"host":"evil","logins":[{"user":"root","fingerprint":"SHA256:x"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, warnings, err := Load([]string{good, write(strings.ReplaceAll(tt.name, " ", "_")+".json", tt.body)})
			if err != nil {
				t.Fatal(err)
			}
			if len(warnings) != 2 { // the good file's own warning, plus one for the bad input
				t.Fatalf("warnings=%v", warnings)
			}
			if len(g.Edges()) != 1 {
				t.Fatalf("bad input changed the graph: %v", g.Edges())
			}
		})
	}
}
