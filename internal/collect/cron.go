package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/swayam5342/rootpath/internal/graph"
)

// cronJob is one line of /etc/crontab or /etc/cron.d.
type cronJob struct {
	user, command, source string
}

// cronTarget is an absolute path in a cron command. sure is false when the
// path is only an argument, so the job may not run it.
type cronTarget struct {
	path string
	sure bool
}

// runParts are folders whose programs cron runs as root.
var runParts = []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"}

var cronEnv = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

// checkCron finds cron jobs whose program, or its folder, others can write.
func checkCron(h *Host) error {
	files := []string{"/etc/crontab"}
	entries, dirErr := os.ReadDir(h.path("/etc/cron.d"))
	for _, e := range entries {
		// cron skips hidden files and editor backups
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), "~") {
			files = append(files, filepath.Join("/etc/cron.d", e.Name()))
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(h.path(f))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.warn("cron: cannot read %s; run as root to include it", f)
			continue
		}
		jobs, warnings := parseCrontab(string(data), f)
		for _, w := range warnings {
			h.warn("cron: %s", w)
		}
		for _, j := range jobs {
			h.addCronJob(j)
		}
	}
	for _, dir := range runParts {
		entries, err := os.ReadDir(h.path(dir))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.warn("cron: cannot read %s; run as root to include it", dir)
			continue
		}
		h.addCronTarget("root", dir, dir, true, false) // a writable folder lets anyone add a program
		for _, e := range entries {
			fi, err := e.Info()
			if err != nil || fi.IsDir() {
				continue
			}
			// run-parts only runs executable files, and only the owner can chmod one
			h.addCronTarget("root", filepath.Join(dir, e.Name()), dir, fi.Mode()&0o111 != 0, false)
		}
	}
	if os.IsNotExist(dirErr) {
		return nil
	}
	return dirErr
}

// parseCrontab reads the system crontab format, where the field after the
// schedule names the user the command runs as.
func parseCrontab(text, source string) (jobs []cronJob, warnings []string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || cronEnv.MatchString(line) {
			continue
		}
		f := strings.Fields(line)
		n := 5 // schedule fields, or one for @daily and friends
		if strings.HasPrefix(f[0], "@") {
			n = 1
		}
		if len(f) < n+2 {
			warnings = append(warnings, source+": skipped (unrecognised syntax): "+line)
			continue
		}
		// shortcut: an unescaped % ends the command and \% is not handled, upgrade if real crontabs use it.
		cmd, _, _ := strings.Cut(strings.Join(f[n+1:], " "), "%")
		jobs = append(jobs, cronJob{user: f[n], command: strings.TrimSpace(cmd), source: source})
	}
	return jobs, warnings
}

// cronTargets finds the absolute paths in a cron command. The program, or the
// script given to an interpreter, surely runs; any other path is an argument.
func cronTargets(command string) []cronTarget {
	var out []cronTarget
	pos, first, prev := 0, "", ""
	for _, tok := range strings.Fields(command) {
		switch tok {
		case "&&", "||", ";", "|", "(", ")":
			pos, prev = 0, tok // a new command starts
			continue
		}
		p := strings.Trim(tok, `"'();`)
		if strings.HasPrefix(p, "/") && !strings.HasSuffix(prev, ">") { // skip redirect targets
			out = append(out, cronTarget{p, pos == 0 || pos == 1 && canSpawnShell(first)})
		}
		if pos == 0 {
			first = p
		}
		pos, prev = pos+1, tok
	}
	return out
}

func (h *Host) addCronJob(j cronJob) {
	if !h.G.Has(h.userID(j.user)) {
		h.warn("cron: %s: job runs as unknown user %s", j.source, j.user)
		return
	}
	targets := cronTargets(j.command)
	if len(targets) == 0 {
		h.warn("cron: %s: no absolute path in %q; PATH lookup is not modelled", j.source, j.command)
	}
	for _, t := range targets {
		h.addCronTarget(j.user, t.path, j.source, t.sure, true)
	}
}

// addCronTarget checks a path cron runs and, for a file, its folder: whoever
// can write the folder can replace the file, or create it if it is missing.
func (h *Host) addCronTarget(user, path, source string, sure, checkFolder bool) {
	fi, err := os.Stat(h.path(path))
	if err != nil && !os.IsNotExist(err) {
		h.warn("cron: cannot read %s: %v", path, err)
		return
	}
	if fi != nil {
		if !fi.Mode().IsRegular() && !fi.IsDir() {
			return // a device such as /dev/null
		}
		if uid, gid, ok := owner(fi); ok {
			h.addCronEdges(user, path, path, source, fi.Mode(), uid, gid, sure)
		}
		if fi.IsDir() {
			return
		}
	}
	if !checkFolder {
		return
	}
	dir := filepath.Dir(path)
	dfi, err := os.Stat(h.path(dir))
	if err != nil {
		return // no folder, so the job cannot run anything there
	}
	// In a sticky folder such as /tmp, others can create a missing file but not replace one.
	if fi != nil && dfi.Mode()&os.ModeSticky != 0 {
		return
	}
	if uid, gid, ok := owner(dfi); ok {
		h.addCronEdges(user, path, dir, source, dfi.Mode(), uid, gid, sure)
	}
}

// addCronEdges links whoever can write `writable` to the user cron runs
// `target` as. It is separate from the file reads so tests need no chown.
func (h *Host) addCronEdges(user, target, writable, source string, mode os.FileMode, uid, gid int, sure bool) {
	to := h.userID(user)
	ids, names := h.writers(writable, mode, uid, gid)
	for i, from := range ids {
		if from == to {
			continue
		}
		why := names[i] + " can write to " + target
		if writable != target {
			why = names[i] + " can write to " + writable + ", so can replace " + target
		}
		why += ", which cron runs as " + user
		if !sure {
			why += "; check that the job really runs it"
		}
		h.edge(graph.Edge{From: from, To: to, Type: "CanEditCronJob", Cost: costEasy, Possible: !sure,
			Why: why + " [" + source + "]", Fix: "Make " + writable + " writable only by " + user,
			Technique: "T1053.003"})
	}
}

// writers lists who can change a file or folder: its owner, who can always
// chmod it, its group when group-writable, and everyone when world-writable.
// writableBy answers the same question for one principal.
func (h *Host) writers(path string, mode os.FileMode, uid, gid int) (ids, names []string) {
	if name, ok := h.userByUID(uid); ok {
		ids, names = append(ids, h.userID(name)), append(names, name)
	} else {
		h.warn("cron: %s is owned by unknown UID %d", path, uid)
	}
	if mode&0o020 != 0 {
		if name, ok := h.groupByGID(gid); ok {
			ids, names = append(ids, h.groupID(name)), append(names, "group "+name)
		} else {
			h.warn("cron: %s belongs to unknown GID %d", path, gid)
		}
	}
	if mode&0o002 != 0 {
		ids, names = append(ids, h.groupID(everyone)), append(names, "everyone")
	}
	return ids, names
}
