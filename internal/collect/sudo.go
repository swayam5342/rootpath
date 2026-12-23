package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/swayam5342/rootpath/internal/graph"
)

// sudoRule is one command that one principal may run as one target user.
type sudoRule struct {
	principal string // "dev" or "%group" or "ALL"
	target    string // user the command runs as
	command   string // "ALL" or a path, maybe with arguments
	noPasswd  bool
	noExec    bool
	hasDeny   bool // the same rule also contains a "!command"
	source    string
}

// checkSudo reads /etc/sudoers and /etc/sudoers.d.
func checkSudo(h *Host) error {
	files := []string{"/etc/sudoers"}
	entries, dirErr := os.ReadDir(h.path("/etc/sudoers.d"))
	for _, e := range entries {
		// sudo itself ignores names that contain a dot or end in ~
		if !e.IsDir() && !strings.Contains(e.Name(), ".") && !strings.HasSuffix(e.Name(), "~") {
			files = append(files, filepath.Join("/etc/sudoers.d", e.Name()))
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(h.path(f))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.warn("sudo: cannot read %s; run as root to include it", f)
			continue
		}
		rules, warnings := parseSudoers(string(data), f, h.Name)
		for _, w := range warnings {
			h.warn("sudo: %s", w)
		}
		for _, r := range rules {
			h.addSudoRule(r)
		}
	}
	if os.IsNotExist(dirErr) {
		return nil
	}
	return dirErr
}

func (h *Host) addSudoRule(r sudoRule) {
	var from string
	switch {
	case r.principal == "ALL":
		from = h.groupID(everyone)
	case strings.HasPrefix(r.principal, "%"):
		from = h.groupID(r.principal[1:])
	default:
		from = h.userID(r.principal)
	}
	to := h.userID(r.target)
	if !h.G.Has(from) || !h.G.Has(to) || from == to {
		return // the rule names an account that is not on this host
	}

	e := graph.Edge{From: from, To: to, Type: "CanSudo", Cost: costEasy, Technique: "T1548.003",
		Fix: "Tighten the rule for " + r.principal + " in " + r.source}
	program, args, _ := strings.Cut(r.command, " ")
	switch {
	case r.command == "ALL":
		e.Why = "sudo allows any command as " + r.target
		e.Possible = r.hasDeny || r.noExec
	case h.writableBy(r.principal, program):
		e.Why = "sudo runs " + program + " as " + r.target + ", and " + r.principal + " can edit that file"
		e.Fix = "Make " + program + " writable only by root"
	case canSpawnShell(program):
		e.Why = "sudo allows " + r.command + " as " + r.target + ", which can run other programs"
		e.Possible = args != "" || r.noExec
	default:
		return // no known way to abuse this command
	}
	if !r.noPasswd {
		e.Cost = costPassword
		e.Why += " (needs the user's password)"
	}
	e.Why += " [" + r.source + "]"
	h.edge(e)
}

// writableBy reports whether a sudoers principal can change a program file.
func (h *Host) writableBy(principal, program string) bool {
	fi, err := os.Stat(h.path(program))
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if fi.Mode()&0o002 != 0 {
		return true
	}
	uid, gid, ok := owner(fi)
	if !ok {
		return false
	}
	groupWritable := fi.Mode()&0o020 != 0
	if name, isGroup := strings.CutPrefix(principal, "%"); isGroup {
		g, found := h.groupByGID(gid)
		return groupWritable && found && g == name
	}
	for _, u := range h.users {
		if u.name != principal {
			continue
		}
		if u.uid == uid {
			return fi.Mode()&0o200 != 0
		}
		if groupWritable && u.gid == gid {
			return true
		}
		for _, g := range h.groups {
			if groupWritable && g.gid == gid && g.members[principal] {
				return true
			}
		}
	}
	return false
}

var (
	sudoTag   = regexp.MustCompile(`^([A-Z_]+):\s*`)
	aliasName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	listComma = regexp.MustCompile(`\s*,\s*`)
)

// parseSudoers handles the common sudoers syntax. Anything it does not
// understand is returned as a warning, so gaps are never silent.
func parseSudoers(text, source, host string) (rules []sudoRule, warnings []string) {
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Defaults") {
			continue
		}
		skip := func(reason string) {
			warnings = append(warnings, source+": skipped ("+reason+"): "+line)
		}
		if strings.HasPrefix(line, "@include") {
			if line != "@includedir /etc/sudoers.d" {
				skip("custom include")
			}
			continue
		}
		if strings.Contains(strings.Fields(line)[0], "_Alias") {
			skip("aliases not supported yet")
			continue
		}
		left, right, ok := strings.Cut(line, "=")
		who := strings.Fields(listComma.ReplaceAllString(left, ","))
		if !ok || len(who) != 2 {
			skip("unrecognised syntax")
			continue
		}
		hosts := strings.Split(who[1], ",")
		if !contains(hosts, "ALL") && !contains(hosts, host) {
			skip("rule is for another host")
			continue
		}
		specs := parseCommands(right, skip)
		for _, p := range strings.Split(who[0], ",") {
			if p != "ALL" && aliasName.MatchString(p) {
				skip("alias " + p)
				continue
			}
			for _, s := range specs {
				s.principal, s.source = p, source
				rules = append(rules, s)
			}
		}
	}
	return rules, warnings
}

// parseCommands reads "(root) NOPASSWD: /bin/a, /bin/b". The run-as user and
// tags carry over to later commands, as they do in sudo.
func parseCommands(s string, skip func(string)) []sudoRule {
	var out []sudoRule
	targets := []string{"root"}
	noPasswd, noExec, hasDeny := false, false, false

	for _, item := range splitOutsideParens(s) {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "(") {
			runas, rest, ok := strings.Cut(item[1:], ")")
			if !ok {
				skip("unclosed parenthesis")
				return nil
			}
			targets, item = parseRunas(runas, skip), strings.TrimSpace(rest)
		}
		for {
			m := sudoTag.FindStringSubmatch(item)
			if m == nil {
				break
			}
			switch m[1] {
			case "NOPASSWD":
				noPasswd = true
			case "PASSWD":
				noPasswd = false
			case "NOEXEC":
				noExec = true
			case "EXEC":
				noExec = false
			}
			item = item[len(m[0]):]
		}
		switch {
		case strings.HasPrefix(item, "!"):
			hasDeny = true
			continue
		case item != "ALL" && !strings.HasPrefix(item, "/"):
			skip("command " + item)
			continue
		}
		for _, t := range targets {
			out = append(out, sudoRule{target: t, command: item, noPasswd: noPasswd, noExec: noExec})
		}
	}
	for i := range out {
		out[i].hasDeny = hasDeny
	}
	return out
}

// parseRunas turns "ALL:ALL" or "bob,alice" into target users.
func parseRunas(s string, skip func(string)) []string {
	users, _, _ := strings.Cut(s, ":")
	var out []string
	for _, u := range strings.Split(users, ",") {
		u = strings.TrimSpace(u)
		switch {
		case u == "ALL":
			out = append(out, "root") // root is the target that matters
		case u == "" || strings.HasPrefix(u, "%") || strings.HasPrefix(u, "!") || aliasName.MatchString(u):
			skip("run-as entry (" + s + ")")
			if strings.HasPrefix(u, "!") {
				return nil // for example (ALL, !root)
			}
		default:
			out = append(out, u)
		}
	}
	return out
}

func splitOutsideParens(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // an escaped comma belongs to the command
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
