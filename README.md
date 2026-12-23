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

The demo host in `testdata/lab` has a case for every check. Git cannot store SUID bits,
world-writable modes or file owners, so a fresh checkout shows the sudo, SSH and Docker paths,
plus warnings about unknown UIDs: the files belong to you, not to a lab account. `go test` copies
the lab, sets up what git cannot hold, and checks that every check finds its path.

## Layout

| Path | Purpose |
|---|---|
| `internal/graph` | Nodes, edges, Dijkstra, DOT output |
| `internal/collect/collect.go` | Accounts, groups, the list of checks, edge costs |
| `internal/collect/sudo.go` | Sudo check |
| `internal/collect/suid.go` | SUID check |
| `internal/collect/docker.go` | Docker socket and group check |
| `internal/collect/cron.go` | Writable cron job check |
| `internal/collect/ssh.go` | Readable SSH private key check |
| `testdata/lab` | Demo host with a case for every check |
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
  Encrypted PEM and DSA keys print a warning, and a key that opens no account on this host is
  not reported yet.
- "Confirmed" means the configuration allows it. The tool does not try it.
