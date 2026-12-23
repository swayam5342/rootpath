package cloud

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/swayam5342/rootpath/internal/graph"
	"github.com/swayam5342/rootpath/internal/scan"
)

var update = flag.Bool("update", false, "rewrite testdata/aws-lab.json")

// TestLabAccountFile keeps testdata/aws-lab.json, the demo AWS scan, in step
// with Build. web-01 runs as role web-app, which may assume deploy, which is
// admin. To rewrite it: go test ./internal/cloud -run TestLabAccountFile -update
func TestLabAccountFile(t *testing.T) {
	trustEC2 := `{"Statement":{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`
	trustAccount := `{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"}}`
	a := Account{
		ID: acct,
		Principals: []Principal{
			{Kind: graph.IAMRole, Name: "web-app", ARN: arn("role", "web-app"), Profiles: []string{arn("instance-profile", "web-app")},
				Trust: policy(t, trustEC2), Policies: []Doc{{"inline policy deploy-access of role web-app",
					policy(t, `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"`+arn("role", "deploy")+`"}}`)}}},
			{Kind: graph.IAMRole, Name: "deploy", ARN: arn("role", "deploy"), Trust: policy(t, trustAccount),
				Policies: []Doc{{"managed policy AdministratorAccess attached to role deploy", policy(t, adminDoc)}}},
		},
		Instances: []Instance{{ID: "i-0abc1234def567890", Region: "eu-west-1", Name: "web-01", State: "running", Profile: arn("instance-profile", "web-app")}},
	}
	g := graph.New()
	warnings := Build(a, g)
	var buf bytes.Buffer
	if err := scan.Write(&buf, scan.File{Host: acct, Collected: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Warnings: warnings, Nodes: g.Nodes(), Edges: g.Edges()}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join("..", "..", "testdata", "aws-lab.json")
	if *update {
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if want, err := os.ReadFile(p); err != nil || !bytes.Equal(want, buf.Bytes()) {
		t.Fatalf("%s is out of date (%v); rewrite it with: go test ./internal/cloud -run TestLabAccountFile -update", p, err)
	}
}

const acct = "111111111111"

func arn(kind, name string) string { return "arn:aws:iam::" + acct + ":" + kind + "/" + name }

func policy(t *testing.T, doc string) Policy {
	t.Helper()
	p, err := parsePolicy(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const adminDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "anything", true},
		{"sts:*", "sts:assumerole", true},
		{"sts:Assume*", "sts:AssumeRole", true},
		{"s3:*", "sts:assumerole", false},
		{"arn:aws:iam::*:role/dep?oy", "arn:aws:iam::1:role/deploy", true},
		{"arn:aws:iam::*:role/dep?oy", "arn:aws:iam::1:role/depl", false},
		{"a*b*c", "aXbYbZc", true},
		{"a*b*c", "aXbYbZ", false},
		{"", "", true},
	}
	for _, tt := range tests {
		if got := match(tt.pattern, tt.s); got != tt.want {
			t.Errorf("match(%q, %q) = %v", tt.pattern, tt.s, got)
		}
	}
}

func TestParsePolicy(t *testing.T) {
	encoded := url.QueryEscape(`{"Statement": {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}}`)
	p := policy(t, encoded)
	if len(p.Statement) != 1 || p.Statement[0].Principal["AWS"][0] != "*" || p.Statement[0].Action[0] != "sts:AssumeRole" {
		t.Fatalf("%+v", p)
	}
	if _, err := parsePolicy("%7Bnot json"); err == nil {
		t.Fatal("broken policy parsed")
	}
}

func TestEvaluate(t *testing.T) {
	role := arn("role", "deploy")
	tests := []struct {
		name              string
		docs              []string
		allowed, possible bool
	}{
		{"allow", []string{`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"` + role + `"}}`}, true, false},
		{"action case", []string{`{"Statement":{"Effect":"Allow","Action":"STS:assumerole","Resource":"*"}}`}, true, false},
		{"other role", []string{`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"` + arn("role", "ops") + `"}}`}, false, false},
		{"deny wins", []string{`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
			`{"Statement":{"Effect":"Deny","Action":"sts:*","Resource":"*"}}`}, false, false},
		{"condition", []string{`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}}`}, true, true},
		{"deny with condition", []string{`{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},
			{"Effect":"Deny","Action":"sts:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}`}, true, true},
		{"not action", []string{`{"Statement":{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}}`}, true, false},
		{"not action excludes", []string{`{"Statement":{"Effect":"Allow","NotAction":"sts:*","Resource":"*"}}`}, false, false},
		{"not resource", []string{`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","NotResource":"` + role + `"}}`}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var docs []Doc
			for _, d := range tt.docs {
				docs = append(docs, Doc{"test", policy(t, d)})
			}
			if v := evaluate(docs, "sts:AssumeRole", role); v.allowed != tt.allowed || v.possible != tt.possible {
				t.Fatalf("got %+v", v)
			}
		})
	}
}

func TestAdminVerdict(t *testing.T) {
	tests := []struct {
		name              string
		docs              []string
		allowed, possible bool
	}{
		{"administrator", []string{adminDoc}, true, false},
		{"star colon star", []string{`{"Statement":{"Effect":"Allow","Action":["*:*"],"Resource":["*"]}}`}, true, false},
		{"with condition", []string{`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}}`}, true, true},
		{"some deny", []string{adminDoc, `{"Statement":{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}}`}, true, true},
		{"deny all", []string{adminDoc, `{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}`}, false, false},
		{"power user is not admin", []string{`{"Statement":{"Effect":"Allow","NotAction":["iam:*","organizations:*"],"Resource":"*"}}`}, false, false},
		{"one service", []string{`{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var docs []Doc
			for _, d := range tt.docs {
				docs = append(docs, Doc{"test", policy(t, d)})
			}
			if v := adminVerdict(docs); v.allowed != tt.allowed || v.possible != tt.possible {
				t.Fatalf("got %+v", v)
			}
		})
	}
}

// testAccount: bob may assume deploy, which is admin; carol is named in ops's
// trust policy; web-01 runs as role web.
func testAccount(t *testing.T) Account {
	trustAccount := `{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"}}`
	return Account{
		ID: acct,
		Principals: []Principal{
			{Kind: graph.IAMUser, Name: "alice", ARN: arn("user", "alice"), Policies: []Doc{{"managed policy AdministratorAccess attached to user alice", policy(t, adminDoc)}}},
			{Kind: graph.IAMUser, Name: "bob", ARN: arn("user", "bob"), Policies: []Doc{{"inline policy assume of user bob",
				policy(t, `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"`+arn("role", "deploy")+`"}}`)}}},
			{Kind: graph.IAMUser, Name: "carol", ARN: arn("user", "carol")},
			{Kind: graph.IAMUser, Name: "dan", ARN: arn("user", "dan"), Boundary: arn("policy", "limit"), Policies: []Doc{{"test", policy(t, adminDoc)}}},
			{Kind: graph.IAMRole, Name: "deploy", ARN: arn("role", "deploy"), Trust: policy(t, trustAccount),
				Policies: []Doc{{"managed policy AdministratorAccess attached to role deploy", policy(t, adminDoc)}}},
			{Kind: graph.IAMRole, Name: "ops", ARN: arn("role", "ops"),
				Trust: policy(t, `{"Statement":{"Effect":"Allow","Principal":{"AWS":["`+arn("user", "carol")+`","arn:aws:iam::999999999999:root"]},"Action":"sts:AssumeRole"}}`)},
			{Kind: graph.IAMRole, Name: "web", ARN: arn("role", "web"), Profiles: []string{arn("instance-profile", "web")},
				Trust: policy(t, `{"Statement":{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`)},
		},
		Instances: []Instance{
			{ID: "i-1", Region: "eu-west-1", Name: "web-01", State: "running", Profile: arn("instance-profile", "web")},
			{ID: "i-2", Region: "eu-west-1", State: "stopped", Profile: arn("instance-profile", "web")},
			{ID: "i-3", Region: "eu-west-1", State: "running", Profile: arn("instance-profile", "gone")},
		},
	}
}

func TestBuild(t *testing.T) {
	g := graph.New()
	warnings := Build(testAccount(t), g)
	id := func(k graph.Kind, name string) string { return graph.ID(k, acct, name) }
	admin := id(graph.AWSAdmin, "admin")
	tests := []struct {
		from  string
		to    string
		steps int
		cost  int
	}{
		{id(graph.IAMUser, "alice"), admin, 1, 0},
		{id(graph.IAMUser, "bob"), admin, 2, 1}, // assume deploy, which is admin
		{id(graph.IAMUser, "carol"), id(graph.IAMRole, "ops"), 1, 1},
		{id(graph.IAMUser, "dan"), admin, 1, 10}, // a permissions boundary may stop it
		{id(graph.EC2, "i-1"), id(graph.IAMRole, "web"), 1, 1},
		{id(graph.EC2, "i-2"), id(graph.IAMRole, "web"), 1, 11}, // stopped
	}
	for _, tt := range tests {
		path, cost, ok := g.ShortestPath(tt.from, tt.to)
		if !ok || len(path) != tt.steps || cost != tt.cost {
			t.Errorf("%s -> %s: ok=%v steps=%d cost=%d, want %d steps, cost %d", tt.from, tt.to, ok, len(path), cost, tt.steps, tt.cost)
		}
	}
	if _, _, ok := g.ShortestPath(id(graph.IAMUser, "carol"), admin); ok {
		t.Error("carol has no way to admin")
	}
	if g.Has(id(graph.EC2, "i-3")) {
		t.Error("an instance whose profile holds no known role must not get a node")
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "999999999999") || !strings.Contains(warnings[1], "i-3") {
		t.Fatalf("warnings=%v", warnings)
	}
}

type fakeSTS struct{}

func (fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String(acct)}, nil
}

type fakeIAM struct {
	pages []*iam.GetAccountAuthorizationDetailsOutput
}

func (f fakeIAM) GetAccountAuthorizationDetails(_ context.Context, in *iam.GetAccountAuthorizationDetailsInput, _ ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	if in.Marker == nil {
		return f.pages[0], nil
	}
	return f.pages[1], nil
}

// fakeOrg answers DescribeOrganization: master "" means not in an organization.
type fakeOrg struct {
	master string
	err    error
}

func (f fakeOrg) DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	switch {
	case f.err != nil:
		return nil, f.err
	case f.master == "":
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	}
	return &organizations.DescribeOrganizationOutput{Organization: &orgtypes.Organization{MasterAccountId: aws.String(f.master)}}, nil
}

func TestReadOrganization(t *testing.T) {
	tests := []struct {
		name  string
		org   fakeOrg
		inOrg bool
		warns int
	}{
		{"no organization", fakeOrg{}, false, 0},
		{"management account", fakeOrg{master: acct}, false, 0},
		{"member account", fakeOrg{master: "222222222222"}, true, 0},
		{"access denied", fakeOrg{err: errors.New("AccessDeniedException")}, true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Clients{STS: fakeSTS{}, Org: tt.org, Region: "eu-west-1", EC2: func(r string) EC2API { return fakeEC2{"none"} },
				IAM: fakeIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{}}}}
			a, warnings, err := Read(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			// fakeEC2{"none"} fails to list instances in both regions
			if a.InOrg != tt.inOrg || len(warnings) != tt.warns+2 {
				t.Fatalf("inOrg=%v warnings=%v", a.InOrg, warnings)
			}
		})
	}
}

// TestEscalations gives each user one escalation and checks where it leads.
func TestEscalations(t *testing.T) {
	allow := func(action, resource string) string {
		return `{"Statement":{"Effect":"Allow","Action":"` + action + `","Resource":"` + resource + `"}}`
	}
	trust := func(service string) Policy {
		return policy(t, `{"Statement":{"Effect":"Allow","Principal":{"Service":"`+service+`"},"Action":"sts:AssumeRole"}}`)
	}
	onlyS3 := policy(t, allow("s3:*", "*"))
	user := func(name string, docs ...string) Principal {
		p := Principal{Kind: graph.IAMUser, Name: name, ARN: arn("user", name)}
		for _, d := range docs {
			p.Policies = append(p.Policies, Doc{"inline policy of " + name, policy(t, d)})
		}
		return p
	}
	grp := arn("group", "devs")
	custom := arn("policy", "frank-policy")
	frank := user("frank", allow("iam:CreatePolicyVersion", custom))
	frank.Managed = []string{custom}
	grace := user("grace", allow("iam:PutGroupPolicy", grp))
	grace.Groups = []string{grp}
	boxed := user("boxed", allow("iam:AttachUserPolicy", arn("user", "boxed")))
	boxed.Boundary, boxed.BoundaryPolicy = arn("policy", "only-s3"), &onlyS3

	a := Account{ID: acct, Principals: []Principal{
		user("alice", adminDoc),
		user("eve", allow("iam:AttachUserPolicy", arn("user", "eve"))),
		frank, grace, boxed,
		user("heidi", allow("iam:CreateAccessKey", arn("user", "alice"))),
		user("ivan", allow("iam:UpdateAssumeRolePolicy", arn("role", "deploy"))),
		user("judy", allow("iam:PassRole", "*"), allow("ec2:RunInstances", "*")),
		user("mallory", allow("iam:PassRole", arn("role", "fn")), allow("lambda:*", "*")),
		user("oscar", allow("iam:PassRole", "*")), // PassRole alone starts nothing
		user("peggy", allow("iam:CreateLoginProfile", arn("user", "alice"))),
		{Kind: graph.IAMRole, Name: "deploy", ARN: arn("role", "deploy"), Policies: []Doc{{"admin", policy(t, adminDoc)}}},
		{Kind: graph.IAMRole, Name: "web", ARN: arn("role", "web"), Trust: trust("ec2.amazonaws.com"), Profiles: []string{arn("instance-profile", "web")}},
		{Kind: graph.IAMRole, Name: "fn", ARN: arn("role", "fn"), Trust: trust("lambda.amazonaws.com")},
	}}
	g := graph.New()
	Build(a, g)
	id := func(k graph.Kind, name string) string { return graph.ID(k, acct, name) }
	tests := []struct {
		from, typ, to string
		cost          int // 0 means no such edge
	}{
		{"eve", "CanEditOwnPolicy", id(graph.AWSAdmin, "admin"), 1},
		{"frank", "CanEditOwnPolicy", id(graph.AWSAdmin, "admin"), 1},
		{"grace", "CanEditOwnPolicy", id(graph.AWSAdmin, "admin"), 1},
		{"boxed", "CanEditOwnPolicy", id(graph.AWSAdmin, "admin"), 0}, // its boundary allows only S3
		{"heidi", "CanCreateKey", id(graph.IAMUser, "alice"), 1},
		{"ivan", "CanEditTrust", id(graph.IAMRole, "deploy"), 1},
		{"judy", "CanPassRole", id(graph.IAMRole, "web"), 1},
		{"judy", "CanPassRole", id(graph.IAMRole, "fn"), 0}, // no Lambda rights
		{"mallory", "CanPassRole", id(graph.IAMRole, "fn"), 1},
		{"oscar", "CanPassRole", id(graph.IAMRole, "web"), 0},
		{"peggy", "CanSetPassword", id(graph.IAMUser, "alice"), 11},   // only if alice has no password yet
		{"alice", "CanEditOwnPolicy", id(graph.AWSAdmin, "admin"), 0}, // already admin
	}
	for _, tt := range tests {
		found := 0
		for _, e := range g.Edges() {
			if e.From == id(graph.IAMUser, tt.from) && e.To == tt.to && e.Type == tt.typ {
				found = e.Cost
				if e.Cost == 1 && e.Possible || e.Why == "" || e.Fix == "" {
					t.Errorf("%s: bad edge %+v", tt.from, e)
				}
			}
		}
		if found != tt.cost {
			t.Errorf("%s %s -> %s: cost %d, want %d", tt.from, tt.typ, tt.to, found, tt.cost)
		}
	}
	if _, cost, ok := g.ShortestPath(id(graph.IAMUser, "heidi"), id(graph.AWSAdmin, "admin")); !ok || cost != 1 {
		t.Errorf("heidi should reach admin through alice's new key, cost 1; got %v %d", ok, cost)
	}
}

func TestOrganizationMakesStepsPossible(t *testing.T) {
	a := testAccount(t)
	a.InOrg = true
	g := graph.New()
	Build(a, g)
	path, cost, ok := g.ShortestPath(graph.ID(graph.IAMUser, acct, "alice"), graph.ID(graph.AWSAdmin, acct, "admin"))
	if !ok || cost != costPossible || !strings.Contains(path[0].Why, "service control policies") {
		t.Fatalf("ok=%v cost=%d path=%v", ok, cost, path)
	}
	if _, cost, _ := g.ShortestPath(graph.ID(graph.EC2, acct, "i-1"), graph.ID(graph.IAMRole, acct, "web")); cost != costEasy {
		t.Fatalf("an instance's role needs no IAM permission, so SCPs do not change it; cost %d", cost)
	}
}

type fakeEC2 struct{ region string }

func (fakeEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{{RegionName: aws.String("eu-west-1")}, {RegionName: aws.String("us-east-2")}}}, nil
}

func (f fakeEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	if f.region != "eu-west-1" {
		return nil, errors.New("UnauthorizedOperation")
	}
	profile := &ec2types.IamInstanceProfile{Arn: aws.String(arn("instance-profile", "web"))}
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{
		{InstanceId: aws.String("i-1"), IamInstanceProfile: profile, State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
			Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("web-01")}}},
		{InstanceId: aws.String("i-old"), IamInstanceProfile: profile, State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameTerminated}},
		{InstanceId: aws.String("i-bare"), State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning}},
	}}}}, nil
}

func TestRead(t *testing.T) {
	enc := func(s string) *string { return aws.String(url.QueryEscape(s)) }
	adminARN := "arn:aws:iam::aws:policy/AdministratorAccess"
	c := Clients{
		STS: fakeSTS{},
		IAM: fakeIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{
			{IsTruncated: true, Marker: aws.String("m1"),
				UserDetailList: []iamtypes.UserDetail{{UserName: aws.String("alice"), Arn: aws.String(arn("user", "alice")), GroupList: []string{"admins"},
					AttachedManagedPolicies: []iamtypes.AttachedPolicy{{PolicyName: aws.String("gone"), PolicyArn: aws.String(arn("policy", "gone"))}}}},
				GroupDetailList: []iamtypes.GroupDetail{{GroupName: aws.String("admins"),
					AttachedManagedPolicies: []iamtypes.AttachedPolicy{{PolicyName: aws.String("AdministratorAccess"), PolicyArn: aws.String(adminARN)}}}}},
			{RoleDetailList: []iamtypes.RoleDetail{{RoleName: aws.String("web"), Arn: aws.String(arn("role", "web")),
				AssumeRolePolicyDocument: enc(`{"Statement":{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`),
				InstanceProfileList:      []iamtypes.InstanceProfile{{Arn: aws.String(arn("instance-profile", "web"))}}}},
				Policies: []iamtypes.ManagedPolicyDetail{{PolicyName: aws.String("AdministratorAccess"), Arn: aws.String(adminARN),
					PolicyVersionList: []iamtypes.PolicyVersion{{IsDefaultVersion: false, Document: enc(`{"Statement":[]}`)}, {IsDefaultVersion: true, Document: enc(adminDoc)}}}}},
		}},
		Org:    fakeOrg{},
		EC2:    func(r string) EC2API { return fakeEC2{r} },
		Region: "eu-west-1",
	}
	a, warnings, err := Read(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != acct || len(a.Principals) != 2 || len(a.Instances) != 1 || a.Instances[0].Name != "web-01" {
		t.Fatalf("account=%+v", a)
	}
	if alice := a.Principals[0]; len(alice.Policies) != 1 || !strings.Contains(alice.Policies[0].Source, "group admins") {
		t.Fatalf("alice=%+v", alice)
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "gone") || !strings.Contains(warnings[1], "us-east-2") {
		t.Fatalf("warnings=%v", warnings)
	}

	g := graph.New()
	if w := Build(a, g); len(w) != 0 {
		t.Fatalf("build warnings=%v", w)
	}
	if _, _, ok := g.ShortestPath(graph.ID(graph.IAMUser, acct, "alice"), graph.ID(graph.AWSAdmin, acct, "admin")); !ok {
		t.Fatal("alice's group policy did not make her admin")
	}
}

// TestCallsAreReadOnly fails if a call that could change the account is added.
func TestCallsAreReadOnly(t *testing.T) {
	for _, api := range []reflect.Type{reflect.TypeFor[STSAPI](), reflect.TypeFor[IAMAPI](), reflect.TypeFor[OrganizationsAPI](), reflect.TypeFor[EC2API]()} {
		for i := range api.NumMethod() {
			name := api.Method(i).Name
			if !strings.HasPrefix(name, "Get") && !strings.HasPrefix(name, "List") && !strings.HasPrefix(name, "Describe") {
				t.Errorf("%s.%s does not look read-only", api.Name(), name)
			}
		}
	}
}
