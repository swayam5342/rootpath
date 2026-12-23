package collect

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/swayam5342/rootpath/internal/graph"
)

// skipDirs hold no real SUID files, or hold container layers that are not
// reachable as ordinary host paths.
var skipDirs = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true,
	"/var/lib/docker": true, "/var/lib/containerd": true,
}

// expectedSUID are programs that ship as SUID on common distributions. They
// are designed for it, so they are not reported.
var expectedSUID = map[string]bool{
	"su": true, "sudo": true, "sudoedit": true, "passwd": true, "chsh": true, "chfn": true,
	"gpasswd": true, "newgrp": true, "mount": true, "umount": true, "fusermount": true,
	"fusermount3": true, "pkexec": true, "ping": true, "ssh-keysign": true, "expiry": true,
	"chage": true, "unix_chkpwd": true, "polkit-agent-helper-1": true, "crontab": true,
	"dbus-daemon-launch-helper": true, "at": true, "pppd": true, "ntfs-3g": true,
}

// checkSUID finds files that run as their owner instead of the caller.
func checkSUID(h *Host) error {
	unreadable := 0
	err := filepath.WalkDir(h.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			unreadable++
			return nil // skip what we cannot read and carry on
		}
		rel, err := filepath.Rel(h.Root, p)
		if err != nil {
			return err
		}
		name := filepath.Join("/", rel)
		if d.IsDir() {
			if skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Mode()&os.ModeSetuid == 0 {
			return nil
		}
		if uid, gid, ok := owner(fi); ok {
			h.addSUID(name, fi.Mode(), uid, gid)
		}
		return nil
	})
	if unreadable > 0 {
		h.warn("suid: %d paths could not be read; run as root for full coverage", unreadable)
	}
	return err
}

// addSUID adds caller -> file -> owner. It is separate from the walk so tests
// do not need real SUID files.
func (h *Host) addSUID(path string, mode os.FileMode, uid, gid int) {
	if expectedSUID[filepath.Base(path)] {
		return
	}
	target, ok := h.userByUID(uid)
	if !ok {
		h.warn("suid: %s is owned by unknown UID %d", path, uid)
		return
	}

	// Who may run it? Everyone, or only the file's group.
	var caller string
	switch {
	case mode&0o001 != 0:
		caller = h.groupID(everyone)
	case mode&0o010 != 0:
		name, ok := h.groupByGID(gid)
		if !ok {
			h.warn("suid: %s belongs to unknown GID %d", path, gid)
			return
		}
		caller = h.groupID(name)
	default:
		return // only the owner can run it, so nothing is gained
	}

	known := canSpawnShell(path)
	why := path + " is SUID " + target + " and can run other programs"
	if !known {
		why = path + " is SUID " + target + " and is not a standard system file; review it"
	}
	file := h.G.AddNode(graph.File, h.Name, path)
	h.edge(graph.Edge{From: caller, To: file, Type: "CanExecute", Cost: costFree, Why: "file mode " + mode.String()})
	h.edge(graph.Edge{From: file, To: h.userID(target), Type: "RunsAs", Cost: costEasy, Possible: !known,
		Why: why, Fix: "chmod u-s " + path, Technique: "T1548.001"})
}
