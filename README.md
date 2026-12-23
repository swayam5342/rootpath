# rootpath

Maps how a low-privileged Linux user could reach root, as a graph of chained steps.
It only reads the host and never exploits or changes anything.

Only run it on systems you own or have written permission to test.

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

A scan file holds account names, groups, file paths and key fingerprints, never key contents.
It is still a map of how to attack the host, so keep it private.

The explorer draws the graph, lists every account that reaches root, and shows a route step by
step with its ATT&CK technique and a fix. It listens only on loopback and answers only requests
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
| `internal/scan` | The scan file: writing one, and merging many into one graph |
| `internal/ui` | The local explorer: JSON API and the embedded page in `static/` |
| `internal/collect/collect.go` | Accounts, groups, the list of checks, edge costs |
| `internal/collect/sudo.go` | Sudo check |
| `internal/collect/suid.go` | SUID check |
| `internal/collect/docker.go` | Docker socket and group check |
| `internal/collect/cron.go` | Writable cron job check |
| `internal/collect/ssh.go` | Readable SSH private key check |
| `testdata/lab` | Demo host with a case for every check |
| `testdata/lab-db` | Second demo host, reached from the first by an SSH key |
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
- "Confirmed" means the configuration allows it. The tool does not try it.
