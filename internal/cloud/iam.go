package cloud

import (
	"fmt"
	"slices"
	"strings"

	"github.com/swayam5342/rootpath/internal/graph"
)

// Edge costs, on the same scale as collect's.
const (
	costFree     = 0
	costEasy     = 1
	costPossible = 10
)

// Account is what Read finds, in the form Build needs, so the rules can be
// tested without AWS.
type Account struct {
	ID         string
	Principals []Principal // IAM users and roles
	Instances  []Instance  // EC2 instances with an instance profile
}

// Principal is an IAM user or role.
type Principal struct {
	Kind      graph.Kind // graph.IAMUser or graph.IAMRole
	Name, ARN string
	Policies  []Doc    // inline and managed, a user's groups' included
	Boundary  string   // permissions boundary ARN, if any
	Trust     Policy   // roles only: who may assume it
	Profiles  []string // roles only: ARNs of the instance profiles that hold it
}

// Instance is an EC2 instance that has an instance profile.
type Instance struct {
	ID, Region, Name, State string
	Profile                 string // instance profile ARN
	MetadataOff             bool   // the metadata service is turned off
}

// Build adds an account's principals, instances and the edges between them,
// and returns warnings for what it cannot model.
func Build(a Account, g *graph.Graph) []string {
	var warnings []string
	warn := func(format string, v ...any) { warnings = append(warnings, fmt.Sprintf(format, v...)) }
	add := func(e graph.Edge) {
		if e.Possible {
			e.Cost += costPossible
		}
		if err := g.AddEdge(e); err != nil {
			warn("%v", err)
		}
	}
	admin := g.AddNode(graph.AWSAdmin, a.ID, "admin")
	ids, byARN := map[string]string{}, map[string]*Principal{}
	for i := range a.Principals {
		p := &a.Principals[i]
		ids[p.ARN], byARN[p.ARN] = g.AddNode(p.Kind, a.ID, p.Name), p
	}

	for _, p := range a.Principals {
		v := adminVerdict(p.Policies)
		if !v.allowed {
			continue
		}
		why := v.source + " allows every action on every resource"
		if p.Boundary != "" {
			why += "; permissions boundary " + p.Boundary + " may limit it"
		}
		add(graph.Edge{From: ids[p.ARN], To: admin, Type: "IsAdmin", Cost: costFree, Possible: v.possible || p.Boundary != "",
			Why: why, Fix: "Replace " + v.source + " with a policy that allows only what " + p.Name + " needs"})
	}

	for _, r := range a.Principals {
		if r.Kind == graph.IAMRole {
			for _, e := range trustEdges(a, r, ids, warn) {
				add(e)
			}
		}
	}

	profiles := map[string]*Principal{}
	for i := range a.Principals {
		for _, arn := range a.Principals[i].Profiles {
			profiles[arn] = &a.Principals[i]
		}
	}
	for _, in := range a.Instances {
		r := profiles[in.Profile]
		if r == nil {
			warn("ec2: instance %s has profile %s, which holds no role this scan can see", in.ID, in.Profile)
			continue
		}
		why := "the instance metadata service gives role credentials to code on " + in.ID
		if in.Name != "" {
			why += " (" + in.Name + ")"
		}
		var limits []string
		if in.State != "running" {
			limits = append(limits, "the instance is "+in.State)
		}
		if in.MetadataOff {
			limits = append(limits, "its metadata service is turned off")
		}
		if !trustsService(r.Trust, "ec2.amazonaws.com") {
			limits = append(limits, "the role's trust policy does not name ec2.amazonaws.com")
		}
		if len(limits) > 0 {
			why += "; but " + strings.Join(limits, ", and ")
		}
		node := g.AddNode(graph.EC2, a.ID, in.ID)
		add(graph.Edge{From: node, To: ids[r.ARN], Type: "HasRole", Cost: costEasy, Possible: len(limits) > 0,
			Why: why, Fix: "Give " + in.ID + " a role with only the access it needs", Technique: "T1552.005"})
	}
	return warnings
}

// trustEdges lists who may assume role r. A trust policy that names a user
// or role lets it in directly. One that names the account lets in anyone
// whose own policies allow sts:AssumeRole on the role.
func trustEdges(a Account, r Principal, ids map[string]string, warn func(string, ...any)) []graph.Edge {
	var edges []graph.Edge
	seen := map[string]bool{}
	deny := false
	for _, s := range r.Trust.Statement {
		deny = deny || s.Effect == "Deny"
	}
	link := func(p Principal, possible bool, why, fix string) {
		if p.ARN == r.ARN || seen[p.ARN] {
			return
		}
		seen[p.ARN] = true
		if deny {
			why += "; a Deny in the trust policy may block it"
		}
		edges = append(edges, graph.Edge{From: ids[p.ARN], To: ids[r.ARN], Type: "CanAssume", Cost: costEasy,
			Possible: possible || deny, Why: why, Fix: fix, Technique: "T1078.004"})
	}
	accountRoot := "arn:aws:iam::" + a.ID + ":root"
	for _, s := range r.Trust.Statement {
		if s.Effect != "Allow" || !s.coversAction("sts:AssumeRole") {
			continue
		}
		if len(s.NotPrincipal) > 0 {
			warn("iam: role %s uses NotPrincipal in its trust policy, which is not modelled", r.Name)
		}
		for _, kind := range []string{"Federated", "CanonicalUser"} {
			if len(s.Principal[kind]) > 0 {
				warn("iam: role %s trusts %s principals, which are not modelled", r.Name, kind)
			}
		}
		cond := s.conditional()
		for _, who := range s.Principal["AWS"] {
			switch {
			case who == "*":
				if !cond {
					warn("iam: role %s can be assumed by any AWS account", r.Name)
				}
				for _, p := range a.Principals {
					link(p, cond, "the trust policy of "+r.Name+" allows any principal",
						"Name only the principals that need "+r.Name+" in its trust policy")
				}
			case who == accountRoot || who == a.ID:
				for _, p := range a.Principals {
					v := evaluate(p.Policies, "sts:AssumeRole", r.ARN)
					if !v.allowed {
						continue
					}
					why := "the trust policy of " + r.Name + " trusts account " + a.ID + ", and " + v.source + " allows sts:AssumeRole on it"
					if p.Boundary != "" {
						why += "; permissions boundary " + p.Boundary + " may limit it"
					}
					link(p, cond || v.possible || p.Boundary != "", why, "Remove sts:AssumeRole on "+r.Name+" from "+v.source)
				}
			case ids[who] != "":
				p := findARN(a, who)
				link(p, cond, "the trust policy of "+r.Name+" names "+p.Name, "Remove "+who+" from the trust policy of "+r.Name)
			case strings.HasPrefix(who, "arn:aws:iam::"+a.ID+":"):
				warn("iam: role %s trusts %s, which is not a user or role in this account", r.Name, who)
			default:
				warn("iam: role %s trusts %s in another account, which this scan does not cover", r.Name, who)
			}
		}
	}
	return edges
}

func findARN(a Account, arn string) Principal {
	for _, p := range a.Principals {
		if p.ARN == arn {
			return p
		}
	}
	return Principal{}
}

// trustsService reports whether a trust policy lets an AWS service, such as
// EC2, assume the role.
func trustsService(t Policy, service string) bool {
	for _, s := range t.Statement {
		if s.Effect == "Allow" && s.coversAction("sts:AssumeRole") && slices.Contains(s.Principal["Service"], service) {
			return true
		}
	}
	return false
}
