// Package collect reads a Linux host and adds what it finds to the graph.
// It never changes the host: every check only reads files and metadata.
package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
)

// Edge costs. Tune these: they decide which path is reported first.
const (
	costFree     = 0  // already true, such as group membership
	costEasy     = 1  // works straight away
	costPassword = 5  // the attacker also needs the user's password
	costPossible = 10 // added when a human must confirm the step
)

// everyone is a virtual group that holds every account on the host.
const everyone = "(everyone)"

type account struct {
	name     string
	uid, gid int
	home     string
}

type group struct {
	name    string
	gid     int
	members map[string]bool
}

// Host is one machine being scanned. Root is "/" for the live system, or the
// path of a mounted image or test fixture.
type Host struct {
	Name     string
	Root     string
	G        *graph.Graph
	Warnings []string
	Keys     []scan.Key    // private keys found, for linking hosts in analyze
	Logins   []scan.Login  // authorized_keys lines, for the same
	EC2      *scan.EC2Host // set when the host is an EC2 instance

	users  []account
	groups []group
}

// Check is one privilege escalation check. To add one, write a function with
// this signature and list it in Checks.
type Check struct {
	Name string
	Run  func(*Host) error
}

var Checks = []Check{
	{"sudo", checkSudo},
	{"suid", checkSUID},
	{"docker", checkDocker},
	{"cron", checkCron},
	{"ssh", checkSSH},
}

// Run loads accounts and then runs every check. A failed check becomes a
// warning, so one unreadable file does not stop the scan.
func (h *Host) Run() error {
	if err := h.loadAccounts(); err != nil {
		return err
	}
	for _, c := range Checks {
		if err := c.Run(h); err != nil {
			h.warn("%s check incomplete: %v", c.Name, err)
		}
	}
	h.readEC2()
	return nil
}

// ScanFile is what rootpath collect writes for this host.
func (h *Host) ScanFile(at time.Time) scan.File {
	return scan.File{Host: h.Name, Collected: at, Warnings: h.Warnings, Nodes: h.G.Nodes(), Edges: h.G.Edges(),
		Keys: h.Keys, Logins: h.Logins, EC2: h.EC2}
}

// UserNames lists every account in /etc/passwd order.
func (h *Host) UserNames() []string {
	var names []string
	for _, u := range h.users {
		names = append(names, u.name)
	}
	return names
}

func (h *Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h *Host) warn(format string, a ...any) {
	h.Warnings = append(h.Warnings, fmt.Sprintf(format, a...))
}

func (h *Host) edge(e graph.Edge) {
	if e.Possible {
		e.Cost += costPossible
	}
	if err := h.G.AddEdge(e); err != nil {
		h.warn("%v", err)
	}
}

func (h *Host) loadAccounts() error {
	passwd, err := os.ReadFile(h.path("/etc/passwd"))
	if err != nil {
		return err
	}
	groups, err := os.ReadFile(h.path("/etc/group"))
	if err != nil {
		return err
	}
	h.users, h.groups = parsePasswd(string(passwd)), parseGroup(string(groups))

	root := h.G.AddNode(graph.User, h.Name, "root")
	all := h.G.AddNode(graph.Group, h.Name, everyone)
	for _, u := range h.users {
		id := h.G.AddNode(graph.User, h.Name, u.name)
		h.edge(graph.Edge{From: id, To: all, Type: "MemberOf", Cost: costFree, Why: "every account"})
		if u.uid == 0 && u.name != "root" {
			h.edge(graph.Edge{From: id, To: root, Type: "IsRoot", Cost: costFree,
				Why: u.name + " has UID 0", Fix: "Give " + u.name + " its own UID or remove it"})
		}
	}
	for _, gr := range h.groups {
		gid := h.G.AddNode(graph.Group, h.Name, gr.name)
		for _, u := range h.users {
			if gr.members[u.name] || u.gid == gr.gid {
				h.edge(graph.Edge{From: h.userID(u.name), To: gid, Type: "MemberOf", Cost: costFree,
					Why: u.name + " is in group " + gr.name, Fix: "Remove " + u.name + " from " + gr.name})
			}
		}
	}
	return nil
}

func (h *Host) userID(name string) string  { return graph.ID(graph.User, h.Name, name) }
func (h *Host) groupID(name string) string { return graph.ID(graph.Group, h.Name, name) }

func (h *Host) userByUID(uid int) (string, bool) {
	if uid == 0 {
		return "root", true
	}
	for _, u := range h.users {
		if u.uid == uid {
			return u.name, true
		}
	}
	return "", false
}

func (h *Host) groupByGID(gid int) (string, bool) {
	for _, g := range h.groups {
		if g.gid == gid {
			return g.name, true
		}
	}
	return "", false
}

func parsePasswd(s string) []account {
	var out []account
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 == nil && err2 == nil {
			out = append(out, account{f[0], uid, gid, f[5]})
		}
	}
	return out
}

func parseGroup(s string) []group {
	var out []group
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		g := group{f[0], gid, map[string]bool{}}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.members[m] = true
			}
		}
		out = append(out, g)
	}
	return out
}

// owner returns the numeric owner and group of a file (Linux only).
func owner(fi os.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// shellCapable lists common programs that can start other programs or run
// code, so running one as another user usually means becoming that user.
// It is deliberately short; see gtfobins.github.io to extend it.
var shellCapable = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"python": true, "perl": true, "ruby": true, "node": true, "php": true, "lua": true,
	"vim": true, "vi": true, "nano": true, "emacs": true, "less": true, "more": true, "man": true,
	"find": true, "awk": true, "gawk": true, "env": true, "xargs": true, "tar": true,
	"gdb": true, "strace": true, "nmap": true, "docker": true, "su": true,
}

var versionSuffix = regexp.MustCompile(`[0-9][0-9.]*$`)

// canSpawnShell matches a program by name, so python3.12 counts as python.
func canSpawnShell(path string) bool {
	return shellCapable[versionSuffix.ReplaceAllString(filepath.Base(path), "")]
}
