package collect

import (
	"errors"
	"io/fs"
	"os"

	"github.com/swayam5342/rootpath/internal/graph"
)

// checkDocker finds who may talk to the Docker daemon. Anyone who can start a
// container can mount the host's / into it and write there as root.
func checkDocker(h *Host) error {
	paths := []string{"/run/docker.sock"}
	// /var/run usually links to /run, often by absolute path, which would leave a mounted image.
	if fi, err := os.Lstat(h.path("/var/run")); err == nil && fi.IsDir() {
		paths = append(paths, "/var/run/docker.sock")
	}
	for _, p := range paths {
		fi, err := os.Lstat(h.path(p))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			h.warn("docker: cannot read %s: %v", p, err)
			continue
		}
		_, gid, ok := owner(fi)
		if !ok {
			h.warn("docker: cannot read the owner of %s", p)
			continue
		}
		h.addDocker(p, fi.Mode(), gid, true)
		return nil
	}
	h.addDocker("", 0, 0, false)
	return nil
}

// addDocker adds edges to root for whoever may write to the socket. It is
// separate from the file lookup so tests do not need a real socket. With no
// socket found, the docker group gets a Possible edge: /run is empty in an
// offline image, and the daemon may simply be stopped.
func (h *Host) addDocker(sock string, mode os.FileMode, gid int, found bool) {
	root := h.userID("root")
	fix := "Remove untrusted users from the docker group, or use rootless Docker"
	if !found {
		if h.G.Has(h.groupID("docker")) {
			h.edge(graph.Edge{From: h.groupID("docker"), To: root, Type: "CanUseDocker", Cost: costEasy, Possible: true,
				Why: "group docker exists but no Docker socket was found; check that a root daemon runs",
				Fix: fix, Technique: "T1611"})
		}
		return
	}
	if mode&0o002 != 0 {
		h.edge(graph.Edge{From: h.groupID(everyone), To: root, Type: "CanUseDocker", Cost: costEasy,
			Why: sock + " is writable by everyone, so any user can start a container as root",
			Fix: "chmod o-w " + sock, Technique: "T1611"})
	}
	if mode&0o020 != 0 {
		name, ok := h.groupByGID(gid)
		if !ok {
			h.warn("docker: %s belongs to unknown GID %d", sock, gid)
			return
		}
		h.edge(graph.Edge{From: h.groupID(name), To: root, Type: "CanUseDocker", Cost: costEasy,
			Why: "members of " + name + " can use " + sock + " to start a container as root",
			Fix: fix, Technique: "T1611"})
	}
}
