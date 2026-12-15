# Reperio audit agent

A single static binary that runs once on a server, reads its configuration without changing anything,
and writes a JSON document of facts. It never sends anything over the network in audit mode.

Development tools run in Docker: `./dev.sh test`, `./dev.sh vet`, `./dev.sh fmt`, `./dev.sh build`.

Security check before every release: `./security-check.sh` (gofmt, go vet, tests with the race
detector, staticcheck, gosec, govulncheck against a local copy of the Go vulnerability database;
pinned tool versions, nothing installed on the host, nothing about the code sent anywhere).

## License

Apache License 2.0, see `LICENSE`.
