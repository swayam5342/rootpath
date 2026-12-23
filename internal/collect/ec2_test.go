package collect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadEC2(t *testing.T) {
	const id = "i-0abc1234def567890"
	tests := []struct {
		name     string
		files    map[string]string
		instance string
		firewall string
	}{
		{"not a cloud host", nil, "", ""},
		{"cloud-init", map[string]string{"/var/lib/cloud/data/instance-id": id + "\n"}, id, ""},
		{"nitro asset tag", map[string]string{"/sys/devices/virtual/dmi/id/board_asset_tag": "i-0abc1234\n"}, "i-0abc1234", ""},
		{"another cloud", map[string]string{"/var/lib/cloud/data/instance-id": "iid-datasource-none\n"}, "", ""},
		{"firewall rule", map[string]string{"/var/lib/cloud/data/instance-id": id,
			"/etc/iptables/rules.v4": "-A OUTPUT -d 169.254.169.254/32 -m owner ! --uid-owner 0 -j DROP\n"}, id, "/etc/iptables/rules.v4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "")
			for p, body := range tt.files {
				full := filepath.Join(h.Root, p)
				must(t, os.MkdirAll(filepath.Dir(full), 0o755))
				must(t, os.WriteFile(full, []byte(body), 0o644))
			}
			h.EC2 = nil
			h.readEC2()
			switch {
			case tt.instance == "" && h.EC2 != nil:
				t.Fatalf("ec2=%+v, want none", h.EC2)
			case tt.instance == "":
			case h.EC2 == nil || h.EC2.Instance != tt.instance || h.EC2.Firewall != tt.firewall || h.EC2.From != h.groupID(everyone):
				t.Fatalf("ec2=%+v", h.EC2)
			}
		})
	}
}
