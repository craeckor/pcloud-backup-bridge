# Contributing

Thanks for taking a look. This project is a small, zero-dependency Node.js
service; the goal is that any change can be made correctly without reading every
file.

## Start here

| I want to… | Read |
| --- | --- |
| Understand the design and data flow | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Call or modify an internal function | [docs/API.md](docs/API.md) |
| Add, fix, or debug a test | [docs/TESTING.md](docs/TESTING.md) |
| Follow conventions / avoid breaking things | [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) |
| Report a security problem | [SECURITY.md](SECURITY.md) |
| Get oriented quickly | [AGENTS.md](AGENTS.md) |

## The short version

```bash
npm test             # full suite, no network required
npm run test:scripts # operator shell scripts end to end (needs bash + curl)
npm run check        # syntax check only
```

- **Zero runtime dependencies.** Only `node:` builtins. Adding one is a design
  decision, not a convenience — open an issue first.
- **ES modules**, `import`/`export`, no CommonJS.
- **2-space indent, semicolons, single quotes, ~110 columns.**
- **Errors carry a `code`.** Use the helpers in `src/util/errors.js`
  (`badRequest`, `notFound`, `upstreamError`, …) rather than `res.writeHead` for
  an error, and never throw a bare string.
- **Comments explain why.** Where a line looks odd it is usually working around a
  documented pCloud quirk — say so, or the next person will "simplify" it.

## Before you open a pull request
1. `npm test` passes.
2. If you touched `scripts/`, `npm run test:scripts` passes.
3. If you changed an invariant, update both
   [AGENTS.md](AGENTS.md) and [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).
4. If you changed behaviour an operator can see, update [README.md](README.md).
5. No new secret in any tracked file. `scripts/backup.env` and `.env` are
   git-ignored; only the `*.example` templates are tracked.

The invariants in [docs/CONTRIBUTING.md#invariants](docs/CONTRIBUTING.md#invariants)
are load-bearing. If a change requires breaking one, explain why in the pull
request — chances are there is a reason it exists, often a bug that cost
someone real data.
