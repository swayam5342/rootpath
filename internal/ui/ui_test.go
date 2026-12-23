package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/swayam5342/rootpath/internal/graph"
)

func testGraph(t *testing.T) *graph.Graph {
	t.Helper()
	g := graph.New()
	dev, ops, root := g.AddNode(graph.User, "h", "dev"), g.AddNode(graph.User, "h", "ops"), g.AddNode(graph.User, "h", "root")
	g.AddNode(graph.User, "h", "guest")
	for _, e := range []graph.Edge{{From: dev, To: ops, Type: "CanSudo", Cost: 1}, {From: ops, To: root, Type: "CanSudo", Cost: 1, Fix: "tighten sudo"}} {
		if err := g.AddEdge(e); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func get(t *testing.T, h http.Handler, method, target, host string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAPI(t *testing.T) {
	h := Handler(testGraph(t), nil)

	rec := get(t, h, "GET", "/api/graph", "127.0.0.1:7474")
	var body struct {
		Nodes    []graph.Node `json:"nodes"`
		Edges    []graph.Edge `json:"edges"`
		Warnings []string     `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 200 || len(body.Nodes) != 4 || len(body.Edges) != 2 || body.Warnings == nil {
		t.Fatalf("graph: %d %s", rec.Code, rec.Body)
	}

	rec = get(t, h, "GET", "/api/path?from="+url.QueryEscape("user:h/dev"), "localhost:7474")
	var r route
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil || rec.Code != 200 || r.Cost != 2 || len(r.Path) != 2 || r.From != "user:h/dev" {
		t.Fatalf("path: %d %s", rec.Code, rec.Body)
	}
	if rec = get(t, h, "GET", "/api/path?from="+url.QueryEscape("user:h/guest"), "localhost"); rec.Code != 404 {
		t.Fatalf("no route should be 404, got %d", rec.Code)
	}
	if rec = get(t, h, "GET", "/api/path?from=user:h/dev&to=user:h/ops", "localhost"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"cost":1`) {
		t.Fatalf("path to a chosen node: %d %s", rec.Code, rec.Body)
	}

	rec = get(t, h, "GET", "/api/routes", "[::1]:7474")
	var routes []route
	if err := json.Unmarshal(rec.Body.Bytes(), &routes); err != nil || len(routes) != 2 || routes[0].From != "user:h/ops" {
		t.Fatalf("routes, cheapest first: %s", rec.Body)
	}

	rec = get(t, h, "GET", "/api/fixes", "localhost")
	var cuts []graph.Cut
	if err := json.Unmarshal(rec.Body.Bytes(), &cuts); err != nil || len(cuts) != 1 || cuts[0].Edge.Fix != "tighten sudo" || len(cuts[0].Accounts) != 2 {
		t.Fatalf("fixes: only ops -> root has a fix, and it cuts off dev and ops: %s", rec.Body)
	}
}

func TestPageAndGuard(t *testing.T) {
	h := Handler(testGraph(t), []string{"w"})

	rec := get(t, h, "GET", "/", "127.0.0.1:7474")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<canvas id="graph"`) {
		t.Fatalf("page: %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP missing: %q", csp)
	}
	for _, f := range []string{"/app.js", "/app.css"} {
		if rec := get(t, h, "GET", f, "localhost"); rec.Code != 200 {
			t.Errorf("%s: %d", f, rec.Code)
		}
	}
	tests := []struct {
		name, method, target, host string
		want                       int
	}{
		{"another site's name (DNS rebinding)", "GET", "/api/graph", "evil.example:7474", 403},
		{"LAN address", "GET", "/", "192.168.1.5:7474", 403},
		{"writes are not allowed", "POST", "/api/graph", "localhost", 405},
		{"unknown page", "GET", "/admin", "localhost", 404},
	}
	for _, tt := range tests {
		if rec := get(t, h, tt.method, tt.target, tt.host); rec.Code != tt.want {
			t.Errorf("%s: got %d, want %d", tt.name, rec.Code, tt.want)
		}
	}
}
