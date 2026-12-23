package graph

import "testing"

func TestShortestPathPrefersCheaperLongerRoute(t *testing.T) {
	g := New()
	a, b, c := g.AddNode(User, "h", "a"), g.AddNode(User, "h", "b"), g.AddNode(User, "h", "c")
	for _, e := range []Edge{{From: a, To: c, Cost: 10}, {From: a, To: b, Cost: 1}, {From: b, To: c, Cost: 2}, {From: b, To: a}} {
		if err := g.AddEdge(e); err != nil {
			t.Fatal(err)
		}
	}
	path, cost, ok := g.ShortestPath(a, c)
	if !ok || cost != 3 || len(path) != 2 || path[0].To != b {
		t.Fatalf("got path=%v cost=%d ok=%v", path, cost, ok)
	}
	if _, _, ok := g.ShortestPath(c, a); ok {
		t.Fatal("edges must be directed")
	}
}

func TestAddEdgeRejectsBadInput(t *testing.T) {
	g := New()
	a := g.AddNode(User, "h", "a")
	if g.AddEdge(Edge{From: a, To: "nope"}) == nil {
		t.Error("unknown node accepted")
	}
	if g.AddEdge(Edge{From: a, To: a, Cost: -1}) == nil {
		t.Error("negative cost accepted")
	}
}
