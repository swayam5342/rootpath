// Package scan saves one host's graph as a scan file and merges scan files
// back into one graph: collect on each host, analyze anywhere.
package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/swayam5342/rootpath/internal/graph"
)

// Version is bumped whenever the file layout changes. 2 added Keys and
// Logins, 3 added EC2.
const Version = 3

// File is what rootpath collect prints for one host.
type File struct {
	Version   int          `json:"version"`
	Host      string       `json:"host"`
	Collected time.Time    `json:"collected"`
	Warnings  []string     `json:"warnings"`
	Nodes     []graph.Node `json:"nodes"`
	Edges     []graph.Edge `json:"edges"`
	Keys      []Key        `json:"keys"`
	Logins    []Login      `json:"logins"`
	EC2       *EC2Host     `json:"ec2,omitempty"`
}

// EC2Host says that a host is an EC2 instance, as found in its own files.
type EC2Host struct {
	Instance string `json:"instance"`           // such as i-0abc1234def567890
	Source   string `json:"source"`             // the file the ID was read from
	From     string `json:"from"`               // the node whose holders can reach the metadata service
	Firewall string `json:"firewall,omitempty"` // a saved firewall rule file that mentions 169.254.169.254
}

// Key is a private key file on the host. Only its path and fingerprint are
// kept; Path is also the label of the key's file node.
type Key struct {
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint"`
	Encrypted   bool   `json:"encrypted"` // needs a passphrase
}

// Login is one authorized_keys line: the key with this fingerprint logs in as User.
type Login struct {
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`     // the authorized_keys file
	Restricted  bool   `json:"restricted"` // options such as from= or command= limit it
}

// Write saves one host's scan, filling in Version.
func Write(w io.Writer, f File) error {
	f.Version, f.Collected = Version, f.Collected.UTC()
	if f.Warnings == nil {
		f.Warnings = []string{}
	}
	if f.Keys == nil {
		f.Keys = []Key{}
	}
	if f.Logins == nil {
		f.Logins = []Login{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(f)
}

// Load merges scan files into one graph. A file that cannot be read is an
// error. A bad node or edge inside a file, or a host seen twice, becomes a
// warning, since scan files may come from machines that are not trusted.
func Load(paths []string) (*graph.Graph, []string, error) {
	g := graph.New()
	var warnings []string
	loaded := map[string]string{} // host -> file
	type hostKey struct {
		host string
		Key
	}
	type hostLogin struct {
		host string
		Login
	}
	var keys []hostKey
	logins := map[string][]hostLogin{} // fingerprint -> lines that accept it
	type onEC2 struct {
		host string
		EC2Host
	}
	var ec2Hosts []onEC2
	instances := map[string]string{} // instance ID -> its node in an AWS scan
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
			if n.Kind == graph.EC2 {
				instances[n.Label] = n.ID
			}
		}
		if f.EC2 != nil {
			if own[f.EC2.From] && f.EC2.Instance != "" {
				ec2Hosts = append(ec2Hosts, onEC2{f.Host, *f.EC2})
			} else {
				warnings = append(warnings, fmt.Sprintf("%s: skipped a malformed ec2 entry", p))
			}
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
		for _, k := range f.Keys {
			if !own[graph.ID(graph.File, f.Host, k.Path)] || k.Fingerprint == "" {
				warnings = append(warnings, fmt.Sprintf("%s: skipped key %q, which has no file node or fingerprint", p, k.Path))
				continue
			}
			keys = append(keys, hostKey{f.Host, k})
		}
		for _, l := range f.Logins {
			if !own[graph.ID(graph.User, f.Host, l.User)] || l.Fingerprint == "" {
				warnings = append(warnings, fmt.Sprintf("%s: skipped a login for %q, which is not an account of %s", p, l.User, f.Host))
				continue
			}
			logins[l.Fingerprint] = append(logins[l.Fingerprint], hostLogin{f.Host, l})
		}
	}
	for _, k := range keys {
		for _, l := range logins[k.Fingerprint] {
			if l.host == k.host {
				continue // collect already linked keys on their own host
			}
			e := linkEdge(k.host, k.Key, l.host, l.Login)
			if err := g.AddEdge(e); err != nil {
				warnings = append(warnings, fmt.Sprintf("linking hosts: skipped %v", err))
			}
		}
	}
	for _, h := range ec2Hosts {
		to, ok := instances[h.Instance]
		if !ok {
			warnings = append(warnings, fmt.Sprintf("%s: is EC2 instance %s, which no loaded AWS scan lists with a role", h.host, h.Instance))
			continue
		}
		if err := g.AddEdge(instanceEdge(h.host, h.EC2Host, to)); err != nil {
			warnings = append(warnings, fmt.Sprintf("linking %s to its instance: skipped %v", h.host, err))
		}
	}
	return g, warnings, nil
}

// instanceEdge says that a host is an EC2 instance, so whoever holds h.From
// on it can ask the metadata service for the instance role's credentials.
func instanceEdge(host string, h EC2Host, to string) graph.Edge {
	why := "any process on " + host + " can ask the metadata service at 169.254.169.254 for the role credentials of " +
		h.Instance + " (its ID is in " + h.Source + ")"
	e := graph.Edge{From: h.From, To: to, Type: "OnInstance", Cost: 0, Possible: h.Firewall != "", Why: why,
		Fix: "Let only the users that need it reach 169.254.169.254 on " + host + ", for example with an iptables owner rule"}
	if e.Possible {
		e.Why += "; " + h.Firewall + " mentions that address, so a firewall rule may block it"
		e.Cost += 10 // the same costs as collect: costPossible
	}
	return e
}

// linkEdge says that a key on one host logs in to an account on another. It
// is as sure as the same link inside one host: sshd_config and the network
// are not checked there either.
func linkEdge(keyHost string, k Key, loginHost string, l Login) graph.Edge {
	why := "the key is in " + l.Source + " on " + loginHost
	if k.Encrypted {
		why += "; it needs its passphrase"
	}
	if l.Restricted {
		why += "; options on that line restrict it"
	}
	e := graph.Edge{
		From: graph.ID(graph.File, keyHost, k.Path), To: graph.ID(graph.User, loginHost, l.User),
		Type: "LogsInAs", Cost: 1, Possible: k.Encrypted || l.Restricted, Why: why,
		Fix: "Remove " + k.Fingerprint + " from " + l.Source + " on " + loginHost, Technique: "T1021.004",
	}
	if e.Possible {
		e.Cost += 10 // the same costs as collect: costEasy, plus costPossible
	}
	return e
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

func validKind(k graph.Kind) bool { return slices.Contains(graph.Kinds, k) }
