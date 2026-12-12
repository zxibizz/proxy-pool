# Contributing

You need Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv run pytest      # tests
uvx ruff check     # lint
```

- The package uses the standard library only. Please do not add runtime dependencies.
- Keep the code, comments and documentation in English.
- Commit messages are a single line, `scope: summary`, for example `route: retry through another proxy on early EOF`.
- A change in behaviour or configuration comes with a README update.
- Security issues go through [SECURITY.md](SECURITY.md), not the issue tracker.
