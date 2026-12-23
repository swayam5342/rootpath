// Package scan saves one host's graph as a scan file and merges scan files
// back into one graph: collect on each host, analyze anywhere.
package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/swayam5342/rootpath/internal/graph"
)

// Version is bumped whenever the file layout changes.
const Version = 1

// File is what rootpath collect prints for one host.
type File struct {
	Version   int          `json:"version"`
	Host      string       `json:"host"`
	Collected time.Time    `json:"collected"`
	Warnings  []string     `json:"warnings"`
	Nodes     []graph.Node `json:"nodes"`
	Edges     []graph.Edge `json:"edges"`
}

// Write saves one host's scan.
func Write(w io.Writer, host string, g *graph.Graph, warnings []string, at time.Time) error {
	if warnings == nil {
		warnings = []string{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(File{Version, host, at.UTC(), warnings, g.Nodes(), g.Edges()})
}

// Load merges scan files into one graph. A file that cannot be read is an
// error. A bad node or edge inside a file, or a host seen twice, becomes a
// warning, since scan files may come from machines that are not trusted.
func Load(paths []string) (*graph.Graph, []string, error) {
	g := graph.New()
	var warnings []string
	loaded := map[string]string{} // host -> file
	for _, p := range paths {
		f, err := read(p)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		if first, dup := loaded[f.Host]; dup {
			warnings = append(warnings, fmt.Sprintf("%s: host %s is already loaded from %s; skipped", p, f.Host, first))
			continue
		}
		loaded[f.Host] = p
		for _, w := range f.Warnings {
			warnings = append(warnings, f.Host+": "+w)
		}
		own := map[string]bool{}
		for _, n := range f.Nodes {
			if !validKind(n.Kind) || n.Host != f.Host || n.ID != graph.ID(n.Kind, n.Host, n.Label) {
				warnings = append(warnings, fmt.Sprintf("%s: skipped a malformed node %q", p, n.ID))
				continue
			}
			own[g.AddNode(n.Kind, n.Host, n.Label)] = true
		}
		for _, e := range f.Edges {
			if !own[e.From] || !own[e.To] { // a file may only describe its own host
				warnings = append(warnings, fmt.Sprintf("%s: skipped an edge outside %s: %s -> %s", p, f.Host, e.From, e.To))
				continue
			}
			if err := g.AddEdge(e); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s: skipped %v", p, err))
			}
		}
	}
	return g, warnings, nil
}

func read(path string) (File, error) {
	var f File
	data, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return f, fmt.Errorf("not a scan file: %w", err)
	}
	if f.Version != Version {
		return f, fmt.Errorf("scan file version %d, this rootpath reads %d", f.Version, Version)
	}
	if f.Host == "" {
		return f, errors.New("scan file has no host name")
	}
	return f, nil
}

func validKind(k graph.Kind) bool {
	return k == graph.User || k == graph.Group || k == graph.File
}
