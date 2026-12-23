# rootpath

Maps how a low-privileged Linux user could reach root, or an AWS identity reach admin, as a graph
of chained steps. It only reads and never exploits or changes anything.

Only run it on systems you own or have written permission to test.

The [project site](https://swayam5342.github.io/rootpath/) shows the demo route, and the
[write-up](https://blog.swayam.li/blog/rootpath/) explains the design. The site is plain HTML in
`docs/`, served by GitHub Pages from the `main` branch.

## Use

```sh
go test ./...
go build -o rootpath .

./rootpath -root testdata/lab -host web-01 -from dev     # demo host, safe to run
./rootpath -root testdata/lab -host web-01 -from intern  # readable SSH key, then sudo
sudo ./rootpath                                        # this machine, every user
sudo ./rootpath -format dot | dot -Tsvg > graph.svg    # needs Graphviz
sudo ./rootpath -format json > graph.json
```

It works without sudo, but it then cannot read sudoers and will warn you.

After the routes, the text report ranks the best fixes: the single changes that each cut the most
accounts off from every root account and AWS admin. A change that only forces an account onto a
costlier route is not listed, because the account still gets there.

### Many hosts

Collect on each host, then analyze the files together on your own machine:

```sh
sudo ./rootpath collect > web-01.json            # on each host; -root and -host as above
./rootpath analyze web-01.json db-01.json        # every account's cheapest route to root
./rootpath analyze -from db-01/intern *.json     # name the host when a user is on several
./rootpath ui *.json                             # explorer at http://127.0.0.1:7474
```

Hosts are linked by SSH keys: when a private key on one host has the same fingerprint as an
`authorized_keys` line on another, whoever can read the key can log in there. Try it with the two
demo hosts, where anyone on web-01 can read a key that opens `deploy` on db-01:

```sh
./rootpath collect -root testdata/lab -host web-01 > web-01.json
./rootpath collect -root testdata/lab-db -host db-01 > db-01.json
./rootpath analyze -from web-01/intern web-01.json db-01.json   # 4 steps, cost 2, ends on db-01
```

### AWS

```sh
rootpath collect-aws > aws.json                  # the usual AWS credentials, or -profile NAME
rootpath analyze web-01.json aws.json            # IAM users and roles that reach AWS admin
```

`collect-aws` makes only read-only calls: `sts:GetCallerIdentity`,
`iam:GetAccountAuthorizationDetails`, `organizations:DescribeOrganization`, `ec2:DescribeRegions`
and `ec2:DescribeInstances`. The AWS managed `SecurityAudit` policy allows all of them. It finds:

- users and roles whose policies, their groups' included, allow every action on every resource
  (AWS admin);
- who may assume each role, from its trust policy and, when that trusts the whole account, from
  the caller's own `sts:AssumeRole` permissions;
- EC2 instances and the role their instance profile gives to code running on them;
- known IAM escalations:

| Permission | Step | ATT&CK |
|---|---|---|
| `iam:Attach/Put{User,Group,Role}Policy` on itself or its group, `iam:CreatePolicyVersion` on its own policy | itself → AWS admin | T1098.003 |
| `iam:CreateAccessKey` on another user | → that user | T1098.001 |
| `iam:CreateLoginProfile` or `iam:UpdateLoginProfile` on another user | → that user | T1098.001 |
| `iam:UpdateAssumeRolePolicy` on a role | → that role | T1098.003 |
| `iam:PassRole` with `ec2:RunInstances`, or with `lambda:CreateFunction` and `lambda:InvokeFunction` | → a role trusting EC2 or Lambda | T1078.004 |

A permissions boundary that does not allow a step removes it. Conditions, Deny statements and a
boundary whose document was not returned make a step "possible", not confirmed. Service control
policies cannot be read from a member account, so in an AWS Organization every step that relies on
IAM permissions is "possible". It reads no access keys, passwords or instance user data.

Load a host's scan with its account's and the host is joined to its EC2 instance: `collect` reads
the instance ID from cloud-init's cache or the DMI asset tag, without asking the network. Any local
user, not only root, can get the instance role's credentials from the metadata service at
169.254.169.254, so the link starts from every account on the host. A saved firewall rule that
mentions that address makes it "possible". `testdata/aws-lab.json` is a demo account scan, in which
web-01's role may assume an admin role:

```sh
./rootpath collect -root testdata/lab -host web-01 > web-01.json
./rootpath analyze -from web-01/intern web-01.json testdata/aws-lab.json   # 5 steps, cost 2, AWS admin
```

A scan file holds account names, groups, file paths and key fingerprints, never key contents.
It is still a map of how to attack the host, so keep it private.

The explorer draws the graph, lists every account that reaches root and the best fixes, and shows
a route step by step with its ATT&CK technique and a fix. It listens only on loopback and answers only requests
addressed to `localhost` or `127.0.0.1`.

The demo host in `testdata/lab` has a case for every check. Git cannot store SUID bits,
world-writable modes or file owners, so a fresh checkout shows the sudo, SSH and Docker paths,
plus warnings about unknown UIDs: the files belong to you, not to a lab account. `go test` copies
the lab, sets up what git cannot hold, and checks that every check finds its path.

## Layout

| Path | Purpose |
|---|---|
| `main.go` | The `scan`, `collect`, `analyze` and `ui` commands |
| `internal/graph` | Nodes, edges, Dijkstra, DOT output |
| `internal/cloud` | AWS: read-only calls (`aws.go`), policy rules (`policy.go`), IAM and EC2 edges (`iam.go`) |
| `internal/scan` | The scan file: writing one, and merging many into one graph |
| `internal/ui` | The local explorer: JSON API and the embedded page in `static/` |
| `internal/collect/collect.go` | Accounts, groups, the list of checks, edge costs |
| `internal/collect/sudo.go` | Sudo check |
| `internal/collect/suid.go` | SUID check |
| `internal/collect/docker.go` | Docker socket and group check |
| `internal/collect/cron.go` | Writable cron job check |
| `internal/collect/ssh.go` | Readable SSH private key check |
| `internal/collect/ec2.go` | Finds the host's EC2 instance ID, for linking to AWS |
| `testdata/lab` | Demo host with a case for every check |
| `testdata/lab-db` | Second demo host, reached from the first by an SSH key |
| `testdata/aws-lab.json` | Demo AWS account scan, made by a test from `internal/cloud` |
| `.github/workflows/ci.yml` | gofmt, vet, tests and the demo on every push |

To add a check, write a `func(*Host) error` and add it to `Checks`.

## Known limits

- Sudoers custom includes and numeric (`#uid`) entries are not supported. Custom includes print a
  warning; `#uid` entries are read as comments. A negated user such as `!bob` prints a warning
  and is not modelled. Rules with several host parts (`a = … : b = …`) and folder commands such as
  `/usr/bin/` are not modelled either.
- Sudo's "last matching rule wins" order is not modelled, so a later, stricter rule is missed.
- Only local accounts are read, not LDAP or SSSD.
- The SUID check does not look at `nosuid` mounts, file capabilities or ACLs.
- The cron check reads `/etc/crontab`, `/etc/cron.d` and the `cron.hourly`-style folders, not user
  crontabs in `/var/spool/cron`. Commands found through `PATH` print a warning, and only a
  program's own folder is checked, not the folders above it.
- The SSH check looks for keys only in each account's `~/.ssh`. It does not read `sshd_config`, so
  a key in `authorized_keys` counts even if, for example, `PermitRootLogin no` blocks it.
  Encrypted PEM and DSA keys print a warning.
- Hosts are linked only by SSH keys found in scan files. Whether one host can reach another over
  the network is not checked, and an encrypted key counts as needing a manual check.
- AWS: one account at a time. Roles trusted by other accounts, federated (SAML, OIDC) principals
  and `NotPrincipal` print a warning and are not modelled. Service control policies and
  resource policies are not read, and policy variables such as `${aws:username}` are compared as
  plain text. Only the escalations in the table above are modelled, and `iam:PassRole` grants
  limited to one region or function name are missed.
- A host is linked to its instance by the ID in its own files. Live firewall rules are not read,
  only rules saved in `/etc/iptables/rules.v4`, `/etc/sysconfig/iptables` and `/etc/nftables.conf`.
- "Confirmed" means the configuration allows it. The tool does not try it.

## License

MIT. See [LICENSE](LICENSE).
