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

func TestBestFixesRanksEdgesThatCutOffMostAccounts(t *testing.T) {
	g := New()
	dev, intern, eve := g.AddNode(User, "h", "dev"), g.AddNode(User, "h", "intern"), g.AddNode(User, "h", "eve")
	ops, all, root := g.AddNode(User, "h", "ops"), g.AddNode(Group, "h", "(everyone)"), g.AddNode(User, "h", "root")
	nobody := g.AddNode(User, "h", "nobody") // no route: not counted
	sudo := Edge{From: ops, To: root, Type: "CanSudo", Cost: 1, Fix: "tighten sudo"}
	for _, e := range []Edge{
		{From: dev, To: ops, Type: "CanSudo", Cost: 1, Fix: "a"},
		{From: intern, To: all, Type: "MemberOf"}, // no Fix: never ranked
		{From: all, To: ops, Type: "CanWrite", Cost: 1, Fix: "b"},
		sudo,
		{From: eve, To: ops, Type: "CanSudo", Cost: 1, Fix: "c"},
		{From: eve, To: root, Type: "CanRead", Cost: 15, Fix: "d"}, // eve's second route
	} {
		if err := g.AddEdge(e); err != nil {
			t.Fatal(err)
		}
	}
	cuts := g.BestFixes([]string{dev, eve, intern, nobody})
	if len(cuts) != 3 || cuts[0].Edge != sudo || len(cuts[0].Accounts) != 2 {
		t.Fatalf("cuts=%+v", cuts)
	}
	for _, c := range cuts {
		for _, a := range c.Accounts {
			if a == eve {
				t.Errorf("eve has a second route, so %q does not cut eve off", c.Edge.Fix)
			}
		}
		if c.Edge.Fix == "" {
			t.Errorf("edge without a fix ranked: %+v", c.Edge)
		}
	}
}

func TestCheapestPathPicksTheEasiestRoot(t *testing.T) {
	g := New()
	dev, r1, r2 := g.AddNode(User, "a", "dev"), g.AddNode(User, "a", "root"), g.AddNode(User, "b", "root")
	g.AddNode(Group, "a", "root") // a group named root is not a root account
	for _, e := range []Edge{{From: dev, To: r1, Cost: 5}, {From: dev, To: r2, Cost: 1}} {
		if err := g.AddEdge(e); err != nil {
			t.Fatal(err)
		}
	}
	roots := g.Roots()
	if len(roots) != 2 {
		t.Fatalf("roots=%v", roots)
	}
	path, cost, ok := g.CheapestPath(dev, roots)
	if !ok || cost != 1 || path[0].To != r2 {
		t.Fatalf("path=%v cost=%d ok=%v", path, cost, ok)
	}
	if _, _, ok := g.CheapestPath(r1, []string{r1}); ok {
		t.Fatal("a node is not a path to itself")
	}
}
