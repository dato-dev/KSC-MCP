# GitHub Issues

Track issues and specs in `dato-dev/KSC-MCP` using `gh`. Verify the target with
`gh repo view --json nameWithOwner` before publishing. Pass multiline issue or
comment bodies with `--body-file`.

- Read an issue with `gh issue view <number> --json number,title,body,labels,comments`.
- Use native GitHub sub-issues to break down an effort and native dependencies for blockers.
- Apply the labels in [triage-labels.md](triage-labels.md).

**PRs as a request surface: no.**
