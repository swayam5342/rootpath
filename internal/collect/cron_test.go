package collect

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/swayam5342/rootpath/internal/graph"
)

func TestParseCrontab(t *testing.T) {
	tests := []struct {
		name, line string
		want       []cronJob
		warnings   int
	}{
		{"five fields", "*/5 * * * * root /opt/backup.sh --full", []cronJob{{"root", "/opt/backup.sh --full", "f"}}, 0},
		{"at schedule", "@daily ops /opt/report.sh", []cronJob{{"ops", "/opt/report.sh", "f"}}, 0},
		{"percent ends command", "0 0 * * * root /opt/a.sh % input", []cronJob{{"root", "/opt/a.sh", "f"}}, 0},
		{"environment", "PATH=/usr/bin:/bin", nil, 0},
		{"environment with spaces", "MAILTO = root", nil, 0},
		{"comment", "# 0 0 * * * root /opt/a.sh", nil, 0},
		{"no command", "0 0 * * * root", nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jobs, warnings := parseCrontab(tt.line+"\n", "f")
			if !reflect.DeepEqual(jobs, tt.want) || len(warnings) != tt.warnings {
				t.Fatalf("jobs=%+v warnings=%v", jobs, warnings)
			}
		})
	}
}

func TestCronTargets(t *testing.T) {
	tests := []struct {
		command string
		want    []cronTarget
	}{
		{"/opt/backup.sh --full", []cronTarget{{"/opt/backup.sh", true}}},
		{"/usr/bin/python3 /opt/job.py", []cronTarget{{"/usr/bin/python3", true}, {"/opt/job.py", true}}},
		{"cd /srv && /srv/run.sh", []cronTarget{{"/srv", false}, {"/srv/run.sh", true}}},
		{"/opt/a.sh > /tmp/a.log 2>&1", []cronTarget{{"/opt/a.sh", true}}},
		{"rsync -a /data /backup", []cronTarget{{"/data", false}, {"/backup", false}}},
		{"backup.sh", nil},
	}
	for _, tt := range tests {
		if got := cronTargets(tt.command); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %+v, want %+v", tt.command, got, tt.want)
		}
	}
}

func TestCronEdges(t *testing.T) {
	tests := []struct {
		name     string
		mode     os.FileMode
		uid, gid int
		sure     bool
		user     string
		reach    bool
		cost     int
	}{
		{"world writable", 0o666, 0, 0, true, "guest", true, costEasy},
		{"group writable, member", 0o664, 0, 2000, true, "ops", true, costEasy},
		{"group writable, outsider", 0o664, 0, 2000, true, "guest", false, 0},
		{"owner can always chmod", 0o444, 1002, 1002, true, "ops", true, costEasy},
		{"root only", 0o644, 0, 0, true, "guest", false, 0},
		{"only an argument", 0o666, 0, 0, false, "guest", true, costEasy + costPossible},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "")
			h.addCronEdges("root", "/opt/job.sh", "/opt/job.sh", "/etc/crontab", tt.mode, tt.uid, tt.gid, tt.sure)
			_, cost, ok := h.toRoot(tt.user)
			if ok != tt.reach || cost != tt.cost {
				t.Fatalf("reach=%v cost=%d, want %v %d", ok, cost, tt.reach, tt.cost)
			}
		})
	}
}

// Files on disk are owned by whoever runs the test, so these only ask
// whether guest, who owns nothing, gets in.
func TestCronOnDisk(t *testing.T) {
	const crontab = "* * * * * root /opt/job.sh\n"
	tests := []struct {
		name  string
		files map[string]os.FileMode // path -> mode; a folder ends in /
		to    string
		reach bool
	}{
		{"writable script", map[string]os.FileMode{"/etc/crontab": 0o644, "/opt/job.sh": 0o777}, "root", true},
		{"writable folder", map[string]os.FileMode{"/etc/crontab": 0o644, "/opt/": 0o777, "/opt/job.sh": 0o755}, "root", true},
		{"writable folder, missing script", map[string]os.FileMode{"/etc/crontab": 0o644, "/opt/": 0o777}, "root", true},
		{"sticky folder", map[string]os.FileMode{"/etc/crontab": 0o644, "/opt/": os.ModeSticky | 0o777, "/opt/job.sh": 0o755}, "root", false},
		{"safe script", map[string]os.FileMode{"/etc/crontab": 0o644, "/opt/job.sh": 0o755}, "root", false},
		{"cron.d job as ops", map[string]os.FileMode{"/etc/cron.d/app": 0o644, "/opt/job.sh": 0o777}, "ops", true},
		{"writable cron.daily script", map[string]os.FileMode{"/etc/cron.daily/logrotate": 0o777}, "root", true},
		{"writable cron.daily folder", map[string]os.FileMode{"/etc/cron.daily/": 0o777}, "root", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := newHost(t, "").Root
			for p, mode := range tt.files {
				full := filepath.Join(root, p)
				if p[len(p)-1] == '/' {
					must(t, os.MkdirAll(full, 0o755))
				} else {
					must(t, os.MkdirAll(filepath.Dir(full), 0o755))
					body := ""
					if p == "/etc/crontab" {
						body = crontab
					} else if p == "/etc/cron.d/app" {
						body = "* * * * * ops /opt/job.sh\n"
					}
					must(t, os.WriteFile(full, []byte(body), 0o644))
				}
				must(t, os.Chmod(full, mode)) // Chmod avoids the umask
			}
			h := &Host{Name: "web-01", Root: root, G: graph.New()}
			must(t, h.Run())
			if _, _, ok := h.G.ShortestPath(h.userID("guest"), h.userID(tt.to)); ok != tt.reach {
				t.Fatalf("reach=%v, want %v; warnings %v", ok, tt.reach, h.Warnings)
			}
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
