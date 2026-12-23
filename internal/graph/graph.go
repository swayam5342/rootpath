// Package graph holds the attack graph: who can become, control or reach what.
package graph

import (
	"container/heap"
	"fmt"
	"io"
	"sort"
)

type Kind string

// Linux nodes have a host name as Host; AWS nodes have the account ID.
const (
	User     Kind = "user"
	Group    Kind = "group"
	File     Kind = "file"
	IAMUser  Kind = "iam-user"
	IAMRole  Kind = "iam-role"
	EC2      Kind = "ec2"       // an instance, labelled by its ID
	AWSAdmin Kind = "aws-admin" // full control of the account, labelled "admin"
)

// Kinds lists every kind, for checking scan files.
var Kinds = []Kind{User, Group, File, IAMUser, IAMRole, EC2, AWSAdmin}

type Node struct {
	ID    string `json:"id"`
	Kind  Kind   `json:"kind"`
	Host  string `json:"host"`
	Label string `json:"label"`
}

// Account reports whether an attacker can hold this node as a login: a Linux
// user, an IAM user or an IAM role.
func (n Node) Account() bool { return n.Kind == User || n.Kind == IAMUser || n.Kind == IAMRole }

// Target reports whether this node is a goal: a root account or AWS admin.
func (n Node) Target() bool { return n.Kind == User && n.Label == "root" || n.Kind == AWSAdmin }

// Edge means "an attacker holding From can get To".
type Edge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Type      string `json:"type"`                // e.g. CanSudo, MemberOf
	Cost      int    `json:"cost"`                // lower is easier; never negative
	Possible  bool   `json:"possible"`            // true when it needs a manual check
	Why       string `json:"why"`                 // the evidence
	Fix       string `json:"fix,omitempty"`       // how to break this edge
	Technique string `json:"technique,omitempty"` // MITRE ATT&CK ID
}

type Graph struct {
	nodes map[string]Node
	out   map[string][]Edge
}

func New() *Graph {
	return &Graph{nodes: map[string]Node{}, out: map[string][]Edge{}}
}

// ID builds a node ID. The host is included so many hosts can share one graph.
func ID(kind Kind, host, name string) string {
	return fmt.Sprintf("%s:%s/%s", kind, host, name)
}

// AddNode adds a node if it is new and returns its ID.
func (g *Graph) AddNode(kind Kind, host, name string) string {
	id := ID(kind, host, name)
	if _, ok := g.nodes[id]; !ok {
		g.nodes[id] = Node{ID: id, Kind: kind, Host: host, Label: name}
	}
	return id
}

// AddEdge rejects unknown nodes and negative costs, which would break Dijkstra.
func (g *Graph) AddEdge(e Edge) error {
	if !g.Has(e.From) || !g.Has(e.To) {
		return fmt.Errorf("edge %s -> %s: unknown node", e.From, e.To)
	}
	if e.Cost < 0 {
		return fmt.Errorf("edge %s -> %s: negative cost", e.From, e.To)
	}
	g.out[e.From] = append(g.out[e.From], e)
	return nil
}

func (g *Graph) Has(id string) bool { _, ok := g.nodes[id]; return ok }

// Nodes returns all nodes sorted by ID.
func (g *Graph) Nodes() []Node {
	ns := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i].ID < ns[j].ID })
	return ns
}

// Edges returns all edges, grouped by source node in a stable order.
func (g *Graph) Edges() []Edge {
	es := []Edge{}
	for _, n := range g.Nodes() {
		es = append(es, g.out[n.ID]...)
	}
	return es
}

// ShortestPath runs Dijkstra and returns the cheapest path and its total cost.
func (g *Graph) ShortestPath(from, to string) (path []Edge, cost int, ok bool) {
	if !g.Has(from) || !g.Has(to) {
		return nil, 0, false
	}
	dist := map[string]int{from: 0}
	via := map[string]Edge{}
	done := map[string]bool{}
	q := &queue{{from, 0}}

	for q.Len() > 0 {
		cur := heap.Pop(q).(item)
		if done[cur.id] {
			continue
		}
		done[cur.id] = true
		if cur.id == to {
			break
		}
		for _, e := range g.out[cur.id] {
			next := cur.dist + e.Cost
			if old, seen := dist[e.To]; !seen || next < old {
				dist[e.To] = next
				via[e.To] = e
				heap.Push(q, item{e.To, next})
			}
		}
	}
	if !done[to] {
		return nil, 0, false
	}
	for at := to; at != from; at = via[at].From {
		path = append(path, via[at])
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path, dist[to], true
}

// Roots lists every target: each host's root account and each AWS admin.
func (g *Graph) Roots() []string {
	var ids []string
	for _, n := range g.Nodes() {
		if n.Target() {
			ids = append(ids, n.ID)
		}
	}
	return ids
}

// CheapestPath returns the cheapest path from one node to any of several,
// preferring fewer steps when costs tie.
func (g *Graph) CheapestPath(from string, to []string) (path []Edge, cost int, ok bool) {
	for _, t := range to {
		if t == from {
			continue
		}
		p, c, found := g.ShortestPath(from, t)
		if found && (!ok || c < cost || c == cost && len(p) < len(path)) {
			path, cost, ok = p, c, true
		}
	}
	return path, cost, ok
}

// Cut is one edge that, removed alone, leaves Accounts with no route to any target.
type Cut struct {
	Edge     Edge     `json:"edge"`
	Accounts []string `json:"accounts"`
}

// BestFixes ranks the edges whose removal cuts off the most of starts from
// every target. Edges without a Fix, such as joining (everyone), are skipped.
func (g *Graph) BestFixes(starts []string) []Cut {
	roots, targets := g.Roots(), map[string]bool{}
	for _, r := range roots {
		targets[r] = true
	}
	var cuts []Cut
	at := map[Edge]int{}
	for _, s := range starts {
		path, _, ok := g.CheapestPath(s, roots)
		if !ok {
			continue
		}
		// An edge that cuts s off lies on every route, so on the cheapest one.
		for _, e := range path {
			if e.Fix == "" || g.reaches(s, targets, e) {
				continue
			}
			i, seen := at[e]
			if !seen {
				i, at[e] = len(cuts), len(cuts)
				cuts = append(cuts, Cut{Edge: e})
			}
			cuts[i].Accounts = append(cuts[i].Accounts, s)
		}
	}
	sort.SliceStable(cuts, func(i, j int) bool { return len(cuts[i].Accounts) > len(cuts[j].Accounts) })
	return cuts
}

// reaches reports whether from reaches a target other than itself without skip.
func (g *Graph) reaches(from string, targets map[string]bool, skip Edge) bool {
	seen, stack := map[string]bool{from: true}, []string{from}
	for len(stack) > 0 {
		at := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, e := range g.out[at] {
			if e == skip || seen[e.To] {
				continue
			}
			if targets[e.To] {
				return true
			}
			seen[e.To] = true
			stack = append(stack, e.To)
		}
	}
	return false
}

// WriteDOT prints the graph for Graphviz: rootpath -format dot | dot -Tsvg
func (g *Graph) WriteDOT(w io.Writer) {
	fmt.Fprintln(w, "digraph rootpath {\n  rankdir=LR;")
	for _, n := range g.Nodes() {
		fmt.Fprintf(w, "  %q [label=%q];\n", n.ID, string(n.Kind)+": "+n.Label)
	}
	for _, e := range g.Edges() {
		style := "solid"
		if e.Possible {
			style = "dashed"
		}
		fmt.Fprintf(w, "  %q -> %q [label=%q, style=%s];\n", e.From, e.To, e.Type, style)
	}
	fmt.Fprintln(w, "}")
}

type item struct {
	id   string
	dist int
}

type queue []item

func (q queue) Len() int           { return len(q) }
func (q queue) Less(i, j int) bool { return q[i].dist < q[j].dist }
func (q queue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *queue) Push(x any)        { *q = append(*q, x.(item)) }
func (q *queue) Pop() any {
	old := *q
	x := old[len(old)-1]
	*q = old[:len(old)-1]
	return x
}
