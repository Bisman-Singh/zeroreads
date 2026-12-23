# Contributing

Bug reports, questions and pull requests are welcome.

## Report a problem

Open an [issue](https://github.com/Bisman-Singh/zeroreads/issues/new/choose). Leave out real log lines,
hostnames and credentials. Made-up lines with the same shape are enough.

If zeroreads calls a rule unread although something can read its lines, or a credential shows up in its
output, report it privately as [SECURITY.md](SECURITY.md) says. Such a rule can remove logs that somebody
needs.

## Change something

For anything larger than a small fix, open an issue first, so we agree on it before you spend time.

You need the Go version in `go.mod`. Docker is needed for the runtime tests, and kind and Helm for the
end-to-end tests.

```sh
go build ./cmd/zeroreads
./scripts/check.sh            # before every commit
./scripts/check-runtimes.sh   # when you touch a pipeline runtime or the config zeroreads writes
./e2e/run.sh                  # everything on a local kind cluster, about 75 minutes
```

You do not have to run the end-to-end tests yourself. CI runs them on every pull request.

- A change in behaviour comes with a test that fails without it.
- When zeroreads cannot be sure, it counts the line as read. A change never makes it guess the other way.
- One change per commit, with a one-line message such as `loki: read past the results cache`.
- If users will notice the change, say so in `docs/` and `CHANGELOG.md`.

[AGENTS.md](AGENTS.md) has the layout of the code and the full list of rules.

By contributing you agree that your work is licensed under [Apache-2.0](LICENSE).
