// Command rootpath maps privilege escalation paths on Linux hosts.
// Only run it on systems you own or have written permission to test.
//
//	rootpath [flags]                  scan this host and print its paths
//	rootpath collect [flags]          scan this host and print a scan file
//	rootpath collect-aws [flags]      read an AWS account and print a scan file
//	rootpath analyze [flags] FILE...  merge scan files and print paths
//	rootpath ui [flags] FILE...       explore scan files in your browser
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/swayam5342/rootpath/internal/cloud"
	"github.com/swayam5342/rootpath/internal/collect"
	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
	"github.com/swayam5342/rootpath/internal/ui"
)

func main() {
	args, cmd := os.Args[1:], "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "scan":
		err = runScan(args)
	case "collect":
		err = runCollect(args)
	case "collect-aws":
		err = runCollectAWS(args)
	case "analyze":
		err = runAnalyze(args)
	case "ui":
		err = runUI(args)
	default:
		err = fmt.Errorf("unknown command %q; use collect, collect-aws, analyze or ui, or only flags to scan this host", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rootpath:", err)
		os.Exit(1)
	}
}

func scanFlags(fs *flag.FlagSet) (root, host *string) {
	hostname, _ := os.Hostname()
	root = fs.String("root", "/", "filesystem to scan, such as a mounted image")
	host = fs.String("host", hostname, "host name to use in the graph")
	return root, host
}

func reportFlags(fs *flag.FlagSet) (from, format *string) {
	from = fs.String("from", "", "starting user, as user or host/user (default: every user)")
	format = fs.String("format", "text", "output: text, json or dot")
	return from, format
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("rootpath", flag.ExitOnError)
	root, host := scanFlags(fs)
	from, format := reportFlags(fs)
	fs.Parse(args)
	if err := checkFormat(*format); err != nil {
		return err
	}
	h, err := scanHost(*root, *host)
	if err != nil {
		return err
	}
	return report(h.G, *from, *format)
}

// runCollect prints the scan file to stdout, so rootpath itself never
// writes to the host it scans: rootpath collect > web-01.json
func runCollect(args []string) error {
	fs := flag.NewFlagSet("rootpath collect", flag.ExitOnError)
	root, host := scanFlags(fs)
	fs.Parse(args)
	h, err := scanHost(*root, *host)
	if err != nil {
		return err
	}
	return scan.Write(os.Stdout, h.ScanFile(time.Now()))
}

// runCollectAWS reads an AWS account with read-only calls and prints its
// scan file: rootpath collect-aws > aws.json
func runCollectAWS(args []string) error {
	fs := flag.NewFlagSet("rootpath collect-aws", flag.ExitOnError)
	profile := fs.String("profile", "", "AWS profile to use (default: the usual AWS environment and config)")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	c, warnings, err := cloud.NewClients(ctx, *profile)
	if err != nil {
		return err
	}
	acct, more, err := cloud.Read(ctx, c)
	if err != nil {
		return err
	}
	g := graph.New()
	warnings = append(append(warnings, more...), cloud.Build(acct, g)...)
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return scan.Write(os.Stdout, scan.File{Host: acct.ID, Collected: time.Now(), Warnings: warnings, Nodes: g.Nodes(), Edges: g.Edges()})
}

func runAnalyze(args []string) error {
	fs := flag.NewFlagSet("rootpath analyze", flag.ExitOnError)
	from, format := reportFlags(fs)
	fs.Parse(args)
	if err := checkFormat(*format); err != nil {
		return err
	}
	g, _, err := loadScans(fs.Args())
	if err != nil {
		return err
	}
	return report(g, *from, *format)
}

func runUI(args []string) error {
	fs := flag.NewFlagSet("rootpath ui", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7474", "address to listen on; loopback only")
	fs.Parse(args)
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return fmt.Errorf("-addr: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("-addr %s is not a loopback address; the explorer shows attack paths, so it only listens on this machine", *addr)
	}
	g, warnings, err := loadScans(fs.Args())
	if err != nil {
		return err
	}
	fmt.Printf("rootpath explorer: open http://%s/ (Ctrl+C stops it)\n", *addr)
	srv := &http.Server{Addr: *addr, Handler: ui.Handler(g, warnings), ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

func scanHost(root, host string) (*collect.Host, error) {
	h := &collect.Host{Name: host, Root: root, G: graph.New()}
	if err := h.Run(); err != nil {
		return nil, err
	}
	for _, w := range h.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return h, nil
}

func loadScans(paths []string) (*graph.Graph, []string, error) {
	if len(paths) == 0 {
		return nil, nil, errors.New("give one or more scan files made by rootpath collect")
	}
	g, warnings, err := scan.Load(paths)
	if err != nil {
		return nil, nil, err
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return g, warnings, nil
}

func checkFormat(format string) error {
	if format != "text" && format != "json" && format != "dot" {
		return fmt.Errorf("unknown format %q", format)
	}
	return nil
}

// report prints the graph, or each starting user's cheapest path to any
// host's root account.
func report(g *graph.Graph, from, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"nodes": g.Nodes(), "edges": g.Edges()})
	case "dot":
		g.WriteDOT(os.Stdout)
		return nil
	}
	starts, err := startNodes(g, from)
	if err != nil {
		return err
	}
	name, roots, found := displayName(g), g.Roots(), 0
	for _, s := range starts {
		path, cost, ok := g.CheapestPath(s, roots)
		if !ok {
			continue
		}
		found++
		printPath(name(s), name(path[len(path)-1].To), path, cost)
	}
	if found == 0 {
		fmt.Println("No path to root found by the current checks.")
		return nil
	}
	printFixes(g.BestFixes(starts), name)
	return nil
}

// printFixes lists the single changes that cut the most accounts off from
// every target, top five first.
func printFixes(cuts []graph.Cut, name func(string) string) {
	if len(cuts) == 0 {
		fmt.Println("Best fixes: none. Every account with a route has another one, so no single change cuts it off.")
		return
	}
	fmt.Println("Best fixes (each one alone cuts these accounts off from root and AWS admin):")
	for i, c := range cuts[:min(5, len(cuts))] {
		names := make([]string, len(c.Accounts))
		for j, a := range c.Accounts {
			names[j] = name(a)
		}
		fmt.Printf("  %d. %s\n     cuts off %d: %s\n     edge: %s -> %s  [%s]\n",
			i+1, c.Edge.Fix, len(names), strings.Join(names, ", "), c.Edge.From, c.Edge.To, c.Edge.Type)
	}
	if len(cuts) > 5 {
		fmt.Printf("  and %d more\n", len(cuts)-5)
	}
}

// startNodes finds the user given as "user" or "host/user", or every user
// but root when from is empty.
func startNodes(g *graph.Graph, from string) ([]string, error) {
	var ids []string
	for _, n := range g.Nodes() {
		if !n.Account() || from == "" && n.Target() {
			continue
		}
		if from == "" || from == n.Label || from == n.Host+"/"+n.Label {
			ids = append(ids, n.ID)
		}
	}
	switch {
	case from != "" && len(ids) == 0:
		return nil, fmt.Errorf("no user %q in the scan", from)
	case from != "" && len(ids) > 1:
		return nil, fmt.Errorf("user %q is on several hosts; give it as host/user", from)
	}
	return ids, nil
}

// displayName shows "dev" for a single host and "web-01/dev" for several.
func displayName(g *graph.Graph) func(string) string {
	nodes, hosts := map[string]graph.Node{}, map[string]bool{}
	for _, n := range g.Nodes() {
		nodes[n.ID], hosts[n.Host] = n, true
	}
	return func(id string) string {
		n := nodes[id]
		if len(hosts) == 1 {
			return n.Label
		}
		return n.Host + "/" + n.Label
	}
}

func printPath(from, to string, path []graph.Edge, cost int) {
	fmt.Printf("%s -> %s  (%d steps, cost %d)\n", from, to, len(path), cost)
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
