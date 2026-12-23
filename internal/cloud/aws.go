package cloud

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/swayam5342/rootpath/internal/graph"
)

// The interfaces below are every AWS call rootpath makes. All of them only
// read; TestCallsAreReadOnly keeps it that way.

type STSAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type IAMAPI interface {
	GetAccountAuthorizationDetails(context.Context, *iam.GetAccountAuthorizationDetailsInput, ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error)
}

type OrganizationsAPI interface {
	DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
}

type EC2API interface {
	DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

// Clients holds one client per service. EC2 is regional, so it is made per region.
type Clients struct {
	STS    STSAPI
	IAM    IAMAPI
	Org    OrganizationsAPI
	EC2    func(region string) EC2API
	Region string // where the list of regions is asked for
}

// NewClients uses the usual AWS credentials: environment, shared config and
// profile, SSO, or an instance role.
func NewClients(ctx context.Context, profile string) (Clients, []string, error) {
	var opts []func(*config.LoadOptions) error
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return Clients{}, nil, err
	}
	var warnings []string
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
		warnings = append(warnings, "aws: no region configured; asking us-east-1 for the list of regions")
	}
	return Clients{
		STS:    sts.NewFromConfig(cfg),
		IAM:    iam.NewFromConfig(cfg),
		Org:    organizations.NewFromConfig(cfg),
		EC2:    func(r string) EC2API { return ec2.NewFromConfig(cfg, func(o *ec2.Options) { o.Region = r }) },
		Region: cfg.Region,
	}, warnings, nil
}

// Read collects one account. No IAM access is an error, since nothing could
// be found; a region that cannot be read is a warning.
func Read(ctx context.Context, c Clients) (Account, []string, error) {
	var a Account
	var warnings []string
	warn := func(format string, v ...any) { warnings = append(warnings, fmt.Sprintf(format, v...)) }

	id, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return a, nil, fmt.Errorf("finding the account: %w", err)
	}
	a.ID = aws.ToString(id.Account)

	// Service control policies bind every member account but its organization's
	// management account, and a member account cannot read them.
	org, err := c.Org.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
	var notInOrg *orgtypes.AWSOrganizationsNotInUseException
	switch {
	case errors.As(err, &notInOrg):
	case err != nil:
		a.InOrg = true
		warn("organizations: cannot tell whether the account is in an AWS Organization (%v), so steps that service control policies could block are marked possible", err)
	default:
		a.InOrg = org.Organization == nil || aws.ToString(org.Organization.MasterAccountId) != a.ID
	}

	var users []iamtypes.UserDetail
	var roles []iamtypes.RoleDetail
	groups := map[string]iamtypes.GroupDetail{}
	managed := map[string]Policy{} // ARN -> default version
	pages := iam.NewGetAccountAuthorizationDetailsPaginator(c.IAM, &iam.GetAccountAuthorizationDetailsInput{})
	for pages.HasMorePages() {
		out, err := pages.NextPage(ctx)
		if err != nil {
			return a, nil, fmt.Errorf("reading IAM: %w", err)
		}
		users = append(users, out.UserDetailList...)
		roles = append(roles, out.RoleDetailList...)
		for _, g := range out.GroupDetailList {
			groups[aws.ToString(g.GroupName)] = g
		}
		for _, p := range out.Policies {
			for _, v := range p.PolicyVersionList {
				if !v.IsDefaultVersion {
					continue
				}
				doc, err := parsePolicy(aws.ToString(v.Document))
				if err != nil {
					warn("iam: managed policy %s: %v", aws.ToString(p.PolicyName), err)
					continue
				}
				managed[aws.ToString(p.Arn)] = doc
			}
		}
	}

	missing := map[string]bool{}
	// docs also returns the ARNs of the customer managed policies, which their
	// holder could rewrite with iam:CreatePolicyVersion.
	docs := func(owner string, inline []iamtypes.PolicyDetail, attached []iamtypes.AttachedPolicy) (out []Doc, own []string) {
		for _, p := range inline {
			doc, err := parsePolicy(aws.ToString(p.PolicyDocument))
			if err != nil {
				warn("iam: inline policy %s of %s: %v", aws.ToString(p.PolicyName), owner, err)
				continue
			}
			out = append(out, Doc{"inline policy " + aws.ToString(p.PolicyName) + " of " + owner, doc})
		}
		for _, p := range attached {
			arn := aws.ToString(p.PolicyArn)
			doc, ok := managed[arn]
			if !ok {
				if !missing[arn] {
					warn("iam: managed policy %s was not returned, so its permissions are not counted", arn)
				}
				missing[arn] = true
				continue
			}
			out = append(out, Doc{"managed policy " + aws.ToString(p.PolicyName) + " attached to " + owner, doc})
			if !strings.HasPrefix(arn, "arn:aws:iam::aws:") { // AWS managed policies cannot be changed
				own = append(own, arn)
			}
		}
		return out, own
	}
	boundary := func(p *Principal, b *iamtypes.AttachedPermissionsBoundary) {
		if b == nil {
			return
		}
		p.Boundary = aws.ToString(b.PermissionsBoundaryArn)
		if doc, ok := managed[p.Boundary]; ok {
			p.BoundaryPolicy = &doc
		} else {
			warn("iam: permissions boundary %s of %s was not returned, so steps it could block are marked possible", p.Boundary, p.Name)
		}
	}

	for _, u := range users {
		name := aws.ToString(u.UserName)
		p := Principal{Kind: graph.IAMUser, Name: name, ARN: aws.ToString(u.Arn)}
		p.Policies, p.Managed = docs("user "+name, u.UserPolicyList, u.AttachedManagedPolicies)
		boundary(&p, u.PermissionsBoundary)
		for _, gn := range u.GroupList {
			g, ok := groups[gn]
			if !ok {
				warn("iam: user %s is in group %s, which was not returned", name, gn)
				continue
			}
			more, own := docs("group "+gn, g.GroupPolicyList, g.AttachedManagedPolicies)
			p.Policies, p.Managed = append(p.Policies, more...), append(p.Managed, own...)
			p.Groups = append(p.Groups, aws.ToString(g.Arn))
		}
		a.Principals = append(a.Principals, p)
	}
	for _, r := range roles {
		name := aws.ToString(r.RoleName)
		p := Principal{Kind: graph.IAMRole, Name: name, ARN: aws.ToString(r.Arn)}
		p.Policies, p.Managed = docs("role "+name, r.RolePolicyList, r.AttachedManagedPolicies)
		boundary(&p, r.PermissionsBoundary)
		trust, err := parsePolicy(aws.ToString(r.AssumeRolePolicyDocument))
		if err != nil {
			warn("iam: trust policy of role %s: %v", name, err)
		}
		p.Trust = trust
		for _, ip := range r.InstanceProfileList {
			p.Profiles = append(p.Profiles, aws.ToString(ip.Arn))
		}
		a.Principals = append(a.Principals, p)
	}

	a.Instances = append(a.Instances, readInstances(ctx, c, warn)...)
	return a, warnings, nil
}

// readInstances lists instances that have an instance profile, in every
// region enabled for the account.
func readInstances(ctx context.Context, c Clients, warn func(string, ...any)) []Instance {
	regions := []string{c.Region}
	if out, err := c.EC2(c.Region).DescribeRegions(ctx, &ec2.DescribeRegionsInput{}); err != nil {
		warn("ec2: cannot list regions, so only %s is read: %v", c.Region, err)
	} else {
		regions = regions[:0]
		for _, r := range out.Regions {
			regions = append(regions, aws.ToString(r.RegionName))
		}
	}
	var found []Instance
	for _, region := range regions {
		pages := ec2.NewDescribeInstancesPaginator(c.EC2(region), &ec2.DescribeInstancesInput{})
		for pages.HasMorePages() {
			out, err := pages.NextPage(ctx)
			if err != nil {
				warn("ec2: cannot list instances in %s: %v", region, err)
				break
			}
			for _, res := range out.Reservations {
				for _, in := range res.Instances {
					if in.IamInstanceProfile == nil || in.State != nil && in.State.Name == ec2types.InstanceStateNameTerminated {
						continue
					}
					found = append(found, instance(in, region))
				}
			}
		}
	}
	return found
}

func instance(in ec2types.Instance, region string) Instance {
	i := Instance{ID: aws.ToString(in.InstanceId), Region: region, Profile: aws.ToString(in.IamInstanceProfile.Arn)}
	if in.State != nil {
		i.State = string(in.State.Name)
	}
	if in.MetadataOptions != nil {
		i.MetadataOff = in.MetadataOptions.HttpEndpoint == ec2types.InstanceMetadataEndpointStateDisabled
	}
	for _, t := range in.Tags {
		if aws.ToString(t.Key) == "Name" {
			i.Name = aws.ToString(t.Value)
		}
	}
	return i
}
