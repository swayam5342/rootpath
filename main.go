// Command rootpath maps privilege escalation paths on a Linux host.
// Only run it on systems you own or have written permission to test.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/swayam5342/rootpath/internal/collect"
	"github.com/swayam5342/rootpath/internal/graph"
)

func main() {
	hostname, _ := os.Hostname()
	from := flag.String("from", "", "starting user (default: check every user)")
	root := flag.String("root", "/", "filesystem to scan, such as a mounted image")
	host := flag.String("host", hostname, "host name to use in the graph")
	format := flag.String("format", "text", "output: text, json or dot")
	flag.Parse()

	if err := run(*from, *root, *host, *format); err != nil {
		fmt.Fprintln(os.Stderr, "rootpath:", err)
		os.Exit(1)
	}
}

func run(from, root, host, format string) error {
	if format != "text" && format != "json" && format != "dot" {
		return fmt.Errorf("unknown format %q", format)
	}
	h := &collect.Host{Name: host, Root: root, G: graph.New()}
	if err := h.Run(); err != nil {
		return err
	}
	for _, w := range h.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}

	switch format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"nodes": h.G.Nodes(), "edges": h.G.Edges()})
	case "dot":
		h.G.WriteDOT(os.Stdout)
		return nil
	}

	users := h.UserNames()
	if from != "" {
		if !h.G.Has(graph.ID(graph.User, host, from)) {
			return fmt.Errorf("no user %q on %s", from, host)
		}
		users = []string{from}
	}
	goal := graph.ID(graph.User, host, "root")
	found := 0
	for _, u := range users {
		if u == "root" {
			continue
		}
		path, cost, ok := h.G.ShortestPath(graph.ID(graph.User, host, u), goal)
		if !ok {
			continue
		}
		found++
		printPath(u, path, cost)
	}
	if found == 0 {
		fmt.Println("No path to root found by the current checks.")
	}
	return nil
}

func printPath(user string, path []graph.Edge, cost int) {
	fmt.Printf("%s -> root  (%d steps, cost %d)\n", user, len(path), cost)
	for i, e := range path {
		status := "confirmed"
		if e.Possible {
			status = "possible"
		}
		fmt.Printf("  %d. %s -> %s  [%s, %s]\n     why: %s\n", i+1, e.From, e.To, e.Type, status, e.Why)
		if e.Technique != "" {
			fmt.Printf("     att&ck: %s\n", e.Technique)
		}
		if e.Fix != "" {
			fmt.Printf("     fix: %s\n", e.Fix)
		}
	}
	fmt.Println()
}
