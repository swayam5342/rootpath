// Package cloud reads an AWS account with read-only calls and adds its IAM
// users, roles and EC2 instance roles to the graph.
package cloud

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Policy is an IAM policy document: an identity policy or a role's trust policy.
type Policy struct {
	Statement statements `json:"Statement"`
}

// Statement is one statement. Single values and lists are both accepted, as in IAM.
type Statement struct {
	Effect       string          `json:"Effect"`
	Principal    principals      `json:"Principal"`
	NotPrincipal json.RawMessage `json:"NotPrincipal"`
	Action       strs            `json:"Action"`
	NotAction    strs            `json:"NotAction"`
	Resource     strs            `json:"Resource"`
	NotResource  strs            `json:"NotResource"`
	Condition    json.RawMessage `json:"Condition"`
}

// Doc is a policy and where it comes from, such as "managed policy X attached to group Y".
type Doc struct {
	Source string
	Policy Policy
}

// parsePolicy reads a document as GetAccountAuthorizationDetails returns it:
// URL-encoded JSON. Plain JSON is accepted too.
func parsePolicy(doc string) (Policy, error) {
	var p Policy
	if s := strings.TrimSpace(doc); !strings.HasPrefix(s, "{") {
		dec, err := url.QueryUnescape(s)
		if err != nil {
			return p, fmt.Errorf("policy is not URL-encoded JSON: %w", err)
		}
		doc = dec
	}
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return p, fmt.Errorf("policy is not valid JSON: %w", err)
	}
	return p, nil
}

type strs []string

func (s *strs) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*s = strs{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type statements []Statement

func (s *statements) UnmarshalJSON(b []byte) error {
	if b = bytes.TrimSpace(b); len(b) > 0 && b[0] == '{' {
		var one Statement
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*s = statements{one}
		return nil
	}
	var many []Statement
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// principals maps a principal type (AWS, Service, Federated) to its values.
// "Principal": "*" is read as {"AWS": "*"}.
type principals map[string]strs

func (p *principals) UnmarshalJSON(b []byte) error {
	var star string
	if json.Unmarshal(b, &star) == nil {
		*p = principals{"AWS": {star}}
		return nil
	}
	var m map[string]strs
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*p = m
	return nil
}

func (s Statement) conditional() bool {
	c := strings.TrimSpace(string(s.Condition))
	return c != "" && c != "null" && c != "{}"
}

func (s Statement) coversAction(action string) bool {
	return matchList(s.Action, s.NotAction, strings.ToLower(action), strings.ToLower)
}

func (s Statement) covers(action, resource string) bool {
	return s.coversAction(action) && matchList(s.Resource, s.NotResource, resource, nil)
}

// matchList checks a value against an Action/NotAction or Resource/NotResource pair.
func matchList(list, not strs, value string, fold func(string) string) bool {
	fits := func(p string) bool {
		if fold != nil {
			p = fold(p)
		}
		return match(p, value)
	}
	switch {
	case len(list) > 0:
		return slices.ContainsFunc(list, fits)
	case len(not) > 0:
		return !slices.ContainsFunc(not, fits)
	}
	return false
}

// match reports whether s fits an IAM pattern, where * is any run of
// characters and ? is one. shortcut: policy variables such as ${aws:username}
// are compared as plain text, so a resource that uses one does not match.
func match(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p, i = p+1, i+1
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// verdict is whether a set of policies allows one request.
type verdict struct {
	allowed  bool
	possible bool   // something may block it
	source   string // the policy that allows it
	note     string // what may block it, as "; ..." to add to an edge's Why
}

// evaluate applies IAM's rules to one action on one resource: an explicit
// Deny wins, then any Allow. A Deny or Allow with a condition makes the
// answer possible rather than sure.
func evaluate(docs []Doc, action, resource string) verdict {
	sure, maybe, denyMaybe := "", "", false
	for _, d := range docs {
		for _, s := range d.Policy.Statement {
			if !s.covers(action, resource) {
				continue
			}
			switch {
			case s.Effect == "Deny" && !s.conditional():
				return verdict{}
			case s.Effect == "Deny":
				denyMaybe = true
			case s.Effect == "Allow" && !s.conditional() && sure == "":
				sure = d.Source
			case s.Effect == "Allow" && maybe == "":
				maybe = d.Source
			}
		}
	}
	switch {
	case sure != "" && denyMaybe:
		return verdict{allowed: true, possible: true, source: sure, note: "; a Deny with a condition may block it"}
	case sure != "":
		return verdict{allowed: true, source: sure}
	case maybe != "":
		return verdict{allowed: true, possible: true, source: maybe, note: "; only under the conditions in that policy"}
	}
	return verdict{}
}

// adminVerdict looks for a statement that allows every action on every
// resource, as AdministratorAccess does. Any Deny makes it possible rather
// than sure, unless the Deny blocks everything.
func adminVerdict(docs []Doc) verdict {
	var v verdict
	deny := false
	for _, d := range docs {
		for _, s := range d.Policy.Statement {
			all := (slices.Contains(s.Action, "*") || slices.Contains(s.Action, "*:*")) && slices.Contains(s.Resource, "*")
			switch {
			case s.Effect == "Deny" && all && !s.conditional():
				return verdict{}
			case s.Effect == "Deny":
				deny = true
			case s.Effect == "Allow" && all && (v.source == "" || v.possible && !s.conditional()):
				v = verdict{allowed: true, possible: s.conditional(), source: d.Source}
			}
		}
	}
	switch {
	case v.possible:
		v.note = "; only under the conditions in that policy"
	case v.allowed && deny:
		v.possible, v.note = true, "; a Deny statement may limit it"
	}
	return v
}
