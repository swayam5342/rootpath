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
	var buf bytes.Buffer
	if err := Write(&buf, host, g, []string{"sudo: test warning"}, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, host+".json")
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
		"no host":       `{"version": 1}`,
	} {
		if _, _, err := Load([]string{write(name+".json", body)}); err == nil {
			t.Errorf("%s: loaded without error", name)
		}
	}

	tests := []struct{ name, body string }{
		{"duplicate host", `{"version":1,"host":"web-01","nodes":[],"edges":[]}`},
		{"spoofed node id", `{"version":1,"host":"evil","nodes":[{"id":"user:web-01/root","kind":"user","host":"evil","label":"x"}]}`},
		{"unknown kind", `{"version":1,"host":"evil","nodes":[{"id":"cloud:evil/x","kind":"cloud","host":"evil","label":"x"}]}`},
		{"edge into another host", `{"version":1,"host":"evil","nodes":[{"id":"user:evil/a","kind":"user","host":"evil","label":"a"}],
			"edges":[{"from":"user:evil/a","to":"user:web-01/root","type":"X","cost":0}]}`},
		{"negative cost", `{"version":1,"host":"evil","nodes":[{"id":"user:evil/a","kind":"user","host":"evil","label":"a"},
			{"id":"user:evil/b","kind":"user","host":"evil","label":"b"}],"edges":[{"from":"user:evil/a","to":"user:evil/b","cost":-1}]}`},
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
