// Package ui serves the graph explorer: a local page and a read-only API
// over one merged graph. It is meant for 127.0.0.1 only.
package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"sort"

	"github.com/swayam5342/rootpath/internal/graph"
)

//go:embed static
var static embed.FS

// route is one account's cheapest way to a root account.
type route struct {
	From string       `json:"from"`
	Cost int          `json:"cost"`
	Path []graph.Edge `json:"path"`
}

// Handler serves the explorer for g.
func Handler(g *graph.Graph, warnings []string) http.Handler {
	if warnings == nil {
		warnings = []string{}
	}
	files, err := fs.Sub(static, "static")
	if err != nil {
		panic(err) // the folder is embedded at build time
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /api/graph", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"nodes": g.Nodes(), "edges": g.Edges(), "warnings": warnings})
	})
	mux.HandleFunc("GET /api/routes", func(w http.ResponseWriter, r *http.Request) {
		routes := []route{}
		roots := g.Roots()
		for _, n := range g.Nodes() {
			if n.Kind != graph.User || n.Label == "root" {
				continue
			}
			if path, cost, ok := g.CheapestPath(n.ID, roots); ok {
				routes = append(routes, route{n.ID, cost, path})
			}
		}
		sort.SliceStable(routes, func(i, j int) bool { return routes[i].Cost < routes[j].Cost })
		writeJSON(w, http.StatusOK, routes)
	})
	mux.HandleFunc("GET /api/path", func(w http.ResponseWriter, r *http.Request) {
		to := g.Roots()
		if t := r.URL.Query().Get("to"); t != "" {
			to = []string{t}
		}
		path, cost, ok := g.CheapestPath(r.URL.Query().Get("from"), to)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no route found"})
			return
		}
		writeJSON(w, http.StatusOK, route{path[0].From, cost, path})
	})
	return guard(mux)
}

// guard keeps the explorer local. Checking the Host header stops another
// site from reading the API through DNS rebinding, and the headers stop it
// from framing the page or loading anything from elsewhere into it.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			http.Error(w, "rootpath only answers requests for localhost", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck // the client has gone if this fails
}
