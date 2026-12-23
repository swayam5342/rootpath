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
	pinned    bool // a sha224: etc. digest fixes the file's content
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
	var names, texts []string
	for _, f := range files {
		data, err := os.ReadFile(h.path(f))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.warn("sudo: cannot read %s; run as root to include it", f)
			continue
		}
		names, texts = append(names, f), append(texts, string(data))
	}
	// Aliases apply across files and may be used before they are defined.
	al := aliases{}
	for i := range texts {
		for _, w := range al.add(texts[i], names[i]) {
			h.warn("sudo: %s", w)
		}
	}
	for i := range texts {
		rules, warnings := parseSudoers(texts[i], names[i], h.Name, al)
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
	case !r.pinned && h.writableBy(r.principal, program):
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
	// digest matches a "sha256:<base64> " prefix on a command, its colon maybe escaped.
	digest      = regexp.MustCompile(`^sha(224|256|384|512)\\?:\S+\s+`)
	digestColon = regexp.MustCompile(`\b(sha(?:224|256|384|512)):`)
)

// sudoersLines joins continued lines and drops comments and blank lines.
func sudoersLines(text string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// aliases maps "Kind:NAME" (Kind is User, Runas, Host or Cmnd) to members.
type aliases map[string][]string

// add reads the alias definitions in one file, such as
// "User_Alias ADMINS = alice, %wheel : OPS = bob".
func (a aliases) add(text, source string) (warnings []string) {
	for _, line := range sudoersLines(text) {
		first := strings.Fields(line)[0]
		kind, isAlias := strings.CutSuffix(first, "_Alias")
		if !isAlias {
			continue
		}
		if kind == "Cmd" { // newer sudo accepts Cmd_Alias too
			kind = "Cmnd"
		}
		if kind != "User" && kind != "Runas" && kind != "Host" && kind != "Cmnd" {
			warnings = append(warnings, source+": skipped (unknown alias type): "+line)
			continue
		}
		// A digest's colon does not separate definitions, so escape it first.
		rest := digestColon.ReplaceAllString(strings.TrimPrefix(line, first), `$1\:`)
		for _, def := range splitOutsideParens(rest, ':') {
			name, value, ok := strings.Cut(def, "=")
			name = strings.TrimSpace(name)
			if !ok || name == "ALL" || !aliasName.MatchString(name) {
				warnings = append(warnings, source+": skipped (unrecognised alias): "+strings.TrimSpace(def))
				continue
			}
			a[kind+":"+name] = splitOutsideParens(value, ',')
		}
	}
	return warnings
}

// expand replaces alias names with their members, recursively. A negated
// alias negates each member, so "!SHELLS" becomes "!/bin/sh", "!/bin/bash".
func (a aliases) expand(kind string, items []string, skip func(string)) []string {
	var out []string
	var walk func(items []string, neg bool, depth int)
	walk = func(items []string, neg bool, depth int) {
		for _, it := range items {
			n := neg
			it = strings.TrimSpace(it)
			for strings.HasPrefix(it, "!") {
				n, it = !n, strings.TrimSpace(it[1:])
			}
			members, isAlias := a[kind+":"+it]
			switch {
			case it == "":
			case !isAlias:
				if n {
					it = "!" + it
				}
				out = append(out, it)
			case depth >= 8:
				skip("alias " + it + " nests too deeply, or refers to itself")
			default:
				walk(members, n, depth+1)
			}
		}
	}
	walk(items, false, 0)
	return out
}

// parseSudoers handles the common sudoers syntax. Anything it does not
// understand is returned as a warning, so gaps are never silent.
func parseSudoers(text, source, host string, al aliases) (rules []sudoRule, warnings []string) {
	for _, line := range sudoersLines(text) {
		if strings.HasPrefix(line, "Defaults") {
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
		if strings.HasSuffix(strings.Fields(line)[0], "_Alias") {
			continue // read by aliases.add
		}
		left, right, ok := strings.Cut(line, "=")
		who := strings.Fields(listComma.ReplaceAllString(left, ","))
		if !ok || len(who) != 2 {
			skip("unrecognised syntax")
			continue
		}
		hosts := al.expand("Host", strings.Split(who[1], ","), skip)
		if contains(hosts, "!"+host) || !contains(hosts, "ALL") && !contains(hosts, host) {
			skip("rule is for another host")
			continue
		}
		specs := parseCommands(right, skip, al)
		for _, p := range al.expand("User", strings.Split(who[0], ","), skip) {
			switch {
			case strings.HasPrefix(p, "!"):
				skip("negated user " + p + "; the rest of the list still matches")
				continue
			case p != "ALL" && aliasName.MatchString(p):
				skip("undefined alias " + p)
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
func parseCommands(s string, skip func(string), al aliases) []sudoRule {
	var out []sudoRule
	targets := []string{"root"}
	noPasswd, noExec, hasDeny := false, false, false

	for _, item := range splitOutsideParens(s, ',') {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "(") {
			runas, rest, ok := strings.Cut(item[1:], ")")
			if !ok {
				skip("unclosed parenthesis")
				return nil
			}
			targets, item = parseRunas(runas, skip, al), strings.TrimSpace(rest)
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
		for _, c := range al.expand("Cmnd", []string{item}, skip) {
			pinned := digest.MatchString(c)
			c = digest.ReplaceAllString(c, "")
			switch {
			case strings.HasPrefix(c, "!"):
				hasDeny = true
			case c != "ALL" && !strings.HasPrefix(c, "/"):
				skip("command " + c)
			default:
				for _, t := range targets {
					out = append(out, sudoRule{target: t, command: c, noPasswd: noPasswd, noExec: noExec, pinned: pinned})
				}
			}
		}
	}
	for i := range out {
		out[i].hasDeny = hasDeny
	}
	return out
}

// parseRunas turns "ALL:ALL" or "bob,alice" into target users.
func parseRunas(s string, skip func(string), al aliases) []string {
	users, _, _ := strings.Cut(s, ":")
	var out []string
	for _, u := range al.expand("Runas", strings.Split(users, ","), skip) {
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

// splitOutsideParens splits on sep, but not inside parentheses or after a backslash.
func splitOutsideParens(s string, sep byte) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // an escaped separator belongs to the text
		case '(':
			depth++
		case ')':
			depth--
		case sep:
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
