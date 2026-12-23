package collect

import (
	"bytes"
	"os"
	"regexp"
	"strings"

	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
)

// instanceID matches an EC2 instance ID: i- and 8 or 17 hex digits.
var instanceID = regexp.MustCompile(`^i-[0-9a-f]{8}([0-9a-f]{9})?$`)

// instanceFiles hold the instance ID on EC2: cloud-init's cache, and the DMI
// asset tag on Nitro instances.
var instanceFiles = []string{"/var/lib/cloud/data/instance-id", "/sys/devices/virtual/dmi/id/board_asset_tag"}

// firewallFiles are where iptables and nftables rules are saved for boot.
// shortcut: the live rules are not read, since that needs a command, not a file.
var firewallFiles = []string{"/etc/iptables/rules.v4", "/etc/sysconfig/iptables", "/etc/nftables.conf"}

// readEC2 finds out, from files only, whether the host is an EC2 instance.
// The link to the instance's role is made in analyze, which has the AWS scan.
func (h *Host) readEC2() {
	for _, p := range instanceFiles {
		data, err := os.ReadFile(h.path(p))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.warn("ec2: cannot read %s; run as root to include it", p)
			continue
		}
		if id := strings.TrimSpace(string(data)); instanceID.MatchString(id) {
			// Every account is in (everyone), and any of them can reach the metadata service.
			h.EC2 = &scan.EC2Host{Instance: id, Source: p, From: graph.ID(graph.Group, h.Name, everyone)}
			break
		}
	}
	if h.EC2 == nil {
		return
	}
	for _, p := range firewallFiles {
		data, err := os.ReadFile(h.path(p))
		switch {
		case os.IsNotExist(err):
		case err != nil:
			h.warn("ec2: cannot read %s, so a rule blocking the metadata service may be missed; run as root to include it", p)
		case bytes.Contains(data, []byte("169.254.169.254")):
			h.EC2.Firewall = p
			return
		}
	}
}
