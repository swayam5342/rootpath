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
	InOrg      bool        // a member of an AWS Organization, so service control policies may apply
}

// Principal is an IAM user or role.
type Principal struct {
	Kind           graph.Kind // graph.IAMUser or graph.IAMRole
	Name, ARN      string
	Policies       []Doc    // inline and managed, a user's groups' included
	Managed        []string // ARNs of the customer managed policies among them
	Groups         []string // users only: ARNs of its groups
	Boundary       string   // permissions boundary ARN, if any
	BoundaryPolicy *Policy  // its document, if it was returned
	Trust          Policy   // roles only: who may assume it
	Profiles       []string // roles only: ARNs of the instance profiles that hold it
}

// limit applies what can still block a request p's own policies allow: its
// permissions boundary, checked with check, and the organization's service
// control policies, which cannot be read from a member account.
func (a Account) limit(p Principal, v verdict, check func([]Doc) verdict) verdict {
	if !v.allowed {
		return v
	}
	switch {
	case p.Boundary == "":
	case p.BoundaryPolicy == nil:
		v.possible, v.note = true, v.note+"; permissions boundary "+p.Boundary+" was not returned and may block it"
	default:
		b := check([]Doc{{"permissions boundary " + p.Boundary, *p.BoundaryPolicy}})
		if !b.allowed {
			return verdict{}
		}
		if b.possible {
			v.possible, v.note = true, v.note+"; permissions boundary "+p.Boundary+" allows it only under conditions"
		}
	}
	if a.InOrg {
		v.possible, v.note = true, v.note+"; the organization's service control policies may block it"
	}
	return v
}

// can says whether p may do action on resource.
func (a Account) can(p Principal, action, resource string) verdict {
	return a.limit(p, evaluate(p.Policies, action, resource), func(b []Doc) verdict { return evaluate(b, action, resource) })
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
	ids := map[string]string{}
	for _, p := range a.Principals {
		ids[p.ARN] = g.AddNode(p.Kind, a.ID, p.Name)
	}

	for _, p := range a.Principals {
		v := a.limit(p, adminVerdict(p.Policies), adminVerdict)
		if v.allowed {
			add(graph.Edge{From: ids[p.ARN], To: admin, Type: "IsAdmin", Cost: costFree, Possible: v.possible,
				Why: v.source + " allows every action on every resource" + v.note,
				Fix: "Replace " + v.source + " with a policy that allows only what " + p.Name + " needs"})
		}
		if !v.allowed || v.possible { // a sure admin gains nothing by escalating
			for _, e := range escalations(a, p, ids, admin) {
				add(e)
			}
		}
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
	link := func(p Principal, v verdict, why, fix string) {
		if p.ARN == r.ARN || seen[p.ARN] {
			return
		}
		seen[p.ARN] = true
		why += v.note
		if deny {
			why += "; a Deny in the trust policy may block it"
		}
		edges = append(edges, graph.Edge{From: ids[p.ARN], To: ids[r.ARN], Type: "CanAssume", Cost: costEasy,
			Possible: v.possible || deny, Why: why, Fix: fix, Technique: "T1078.004"})
	}
	// A trust policy that names a principal needs nothing from its own
	// policies, so only service control policies can still block it.
	trusted := func(cond bool) verdict {
		v := verdict{allowed: true}
		if cond {
			v.possible, v.note = true, "; only under the conditions in the trust policy"
		}
		return a.limit(Principal{}, v, nil)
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
					link(p, trusted(cond), "the trust policy of "+r.Name+" allows any principal",
						"Name only the principals that need "+r.Name+" in its trust policy")
				}
			case who == accountRoot || who == a.ID:
				for _, p := range a.Principals {
					v := a.can(p, "sts:AssumeRole", r.ARN)
					if !v.allowed {
						continue
					}
					if cond {
						v.possible, v.note = true, v.note+"; only under the conditions in the trust policy"
					}
					link(p, v, "the trust policy of "+r.Name+" trusts account "+a.ID+", and "+v.source+" allows sts:AssumeRole on it",
						"Remove sts:AssumeRole on "+r.Name+" from "+v.source)
				}
			case ids[who] != "":
				p := findARN(a, who)
				link(p, trusted(cond), "the trust policy of "+r.Name+" names "+p.Name, "Remove "+who+" from the trust policy of "+r.Name)
			case strings.HasPrefix(who, "arn:aws:iam::"+a.ID+":"):
				warn("iam: role %s trusts %s, which is not a user or role in this account", r.Name, who)
			default:
				warn("iam: role %s trusts %s in another account, which this scan does not cover", r.Name, who)
			}
		}
	}
	return edges
}

// escalations are the known IAM privilege escalations open to p: giving
// itself admin by changing a policy that applies to it, taking over another
// user, or becoming a role by rewriting its trust or passing it to new compute.
func escalations(a Account, p Principal, ids map[string]string, admin string) []graph.Edge {
	var edges []graph.Edge
	from, seen := ids[p.ARN], map[string]bool{}
	add := func(to, typ, technique string, v verdict, why, fix string) {
		if seen[to] || to == from {
			return
		}
		seen[to] = true
		edges = append(edges, graph.Edge{From: from, To: to, Type: typ, Cost: costEasy, Possible: v.possible,
			Why: why + v.note, Fix: fix, Technique: technique})
	}

	type change struct{ action, resource, what string }
	var own []change
	switch p.Kind {
	case graph.IAMUser:
		own = append(own, change{"iam:AttachUserPolicy", p.ARN, "attach AdministratorAccess to itself"},
			change{"iam:PutUserPolicy", p.ARN, "give itself an inline policy that allows everything"})
		for _, g := range p.Groups {
			own = append(own, change{"iam:AttachGroupPolicy", g, "attach AdministratorAccess to its group " + lastPart(g)},
				change{"iam:PutGroupPolicy", g, "give its group " + lastPart(g) + " an inline policy that allows everything"})
		}
	case graph.IAMRole:
		own = append(own, change{"iam:AttachRolePolicy", p.ARN, "attach AdministratorAccess to itself"},
			change{"iam:PutRolePolicy", p.ARN, "give itself an inline policy that allows everything"})
	}
	for _, m := range p.Managed {
		own = append(own, change{"iam:CreatePolicyVersion", m, "make a new default version of " + lastPart(m) + ", which applies to it, that allows everything"})
	}
	for _, c := range own {
		if v := a.can(p, c.action, c.resource); v.allowed {
			add(admin, "CanEditOwnPolicy", "T1098.003", v, v.source+" allows "+c.action+" on "+c.resource+", so "+p.Name+" can "+c.what,
				"Remove "+c.action+" from "+v.source)
			break
		}
	}

	for _, o := range a.Principals {
		to := ids[o.ARN]
		switch o.Kind {
		case graph.IAMUser:
			if v := a.can(p, "iam:CreateAccessKey", o.ARN); v.allowed {
				add(to, "CanCreateKey", "T1098.001", v, v.source+" allows iam:CreateAccessKey on "+o.Name+", so "+p.Name+" can make a key that signs in as "+o.Name,
					"Remove iam:CreateAccessKey from "+v.source)
				continue
			}
			mk, upd := a.can(p, "iam:CreateLoginProfile", o.ARN), a.can(p, "iam:UpdateLoginProfile", o.ARN)
			v := mk
			switch {
			case mk.allowed && upd.allowed:
			case mk.allowed:
				v.possible, v.note = true, v.note+"; it works only if "+o.Name+" has no console password yet"
			case upd.allowed:
				v = upd
				v.possible, v.note = true, v.note+"; it works only if "+o.Name+" already has a console password"
			default:
				continue
			}
			add(to, "CanSetPassword", "T1098.001", v, v.source+" allows setting the console password of "+o.Name+", so "+p.Name+" can sign in as "+o.Name,
				"Remove iam:CreateLoginProfile and iam:UpdateLoginProfile from "+v.source)
		case graph.IAMRole:
			if v := a.can(p, "iam:UpdateAssumeRolePolicy", o.ARN); v.allowed {
				add(to, "CanEditTrust", "T1098.003", v, v.source+" allows iam:UpdateAssumeRolePolicy on "+o.Name+", so "+p.Name+" can rewrite its trust policy to let itself in",
					"Remove iam:UpdateAssumeRolePolicy from "+v.source)
				continue
			}
			pass := a.can(p, "iam:PassRole", o.ARN)
			if !pass.allowed {
				continue
			}
			// shortcut: EC2 and Lambda resources are checked with * for the region and name, so a grant
			// limited to one region or function name is missed. Add samples per region if that matters.
			if len(o.Profiles) > 0 && trustsService(o.Trust, "ec2.amazonaws.com") {
				if run := a.can(p, "ec2:RunInstances", "arn:aws:ec2:*:"+a.ID+":instance/*"); run.allowed {
					v := both(pass, run)
					add(to, "CanPassRole", "T1078.004", v, v.source+allow(v)+"iam:PassRole on "+o.Name+" and ec2:RunInstances, so "+p.Name+
						" can start an instance that runs as "+o.Name+" and take its credentials", "Remove iam:PassRole on "+o.Name+" from "+pass.source)
					continue
				}
			}
			if trustsService(o.Trust, "lambda.amazonaws.com") {
				fn := "arn:aws:lambda:*:" + a.ID + ":function:*"
				if mk, inv := a.can(p, "lambda:CreateFunction", fn), a.can(p, "lambda:InvokeFunction", fn); mk.allowed && inv.allowed {
					v := both(pass, mk, inv)
					add(to, "CanPassRole", "T1078.004", v, v.source+allow(v)+"iam:PassRole on "+o.Name+", lambda:CreateFunction and lambda:InvokeFunction, so "+p.Name+
						" can run a function as "+o.Name+" and take its credentials", "Remove iam:PassRole on "+o.Name+" from "+pass.source)
				}
			}
		}
	}
	return edges
}

// both joins verdicts that a step needs together.
func both(vs ...verdict) verdict {
	out := verdict{allowed: true}
	var sources []string
	for _, v := range vs {
		out.allowed = out.allowed && v.allowed
		out.possible = out.possible || v.possible
		if !strings.Contains(out.note, v.note) {
			out.note += v.note
		}
		if !slices.Contains(sources, v.source) {
			sources = append(sources, v.source)
		}
	}
	out.source = strings.Join(sources, " and ")
	return out
}

// allow is the verb for a verdict's source, which may name one policy or several.
func allow(v verdict) string {
	if strings.Contains(v.source, " and ") {
		return " allow "
	}
	return " allows "
}

func lastPart(arn string) string { return arn[strings.LastIndex(arn, "/")+1:] }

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
