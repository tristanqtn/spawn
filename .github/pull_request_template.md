<!-- One concern per pull request: a tool PR that also touches the engine waits for a maintainer. -->

## What and why

## Checklist
- [ ] One concern per PR
- [ ] Adding or changing a tool: `spawn check` on a manifest using the suite evaluates
- [ ] Adding or changing a tool: `spawn smoke <suite>` passes, with a `[smoke]` entry if `command -v <attr>` is not proof enough
- [ ] Changing the engine: `go test -short ./...` passes, and each new test is listed in `test/VALIDATION.md`
