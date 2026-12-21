# Documentation

Four documents, four audiences. Start where you fit.

| Document | Audience | Read it when |
| --- | --- | --- |
| [../README.md](../README.md) | **operators** | you want to install, configure, or call the bridge |
| [../scripts/README.md](../scripts/README.md) | **operators** | you want to schedule backups or migrate an existing archive |
| [../AGENTS.md](../AGENTS.md) | **AI agents**, new contributors | you are about to change code and need orientation |
| [ARCHITECTURE.md](ARCHITECTURE.md) | **maintainers** | you need to understand design decisions and why |
| [API.md](API.md) | **callers of internals** | you need a function's exact contract |
| [TESTING.md](TESTING.md) | **contributors** | you are adding or debugging a test |
| [CONTRIBUTING.md](CONTRIBUTING.md) | **contributors** | you are about to open a change |

---

## Reading paths

**"I want to use this."**
[README.md](../README.md) → [Quick start](../README.md#quick-start) →
[Configuration](../README.md#configuration) → [HTTP API](../README.md#http-api)

**"I want to change this."**
[AGENTS.md](../AGENTS.md) → [ARCHITECTURE.md](ARCHITECTURE.md) →
[CONTRIBUTING.md](CONTRIBUTING.md) → [TESTING.md](TESTING.md)

**"I need to call one function."**
[API.md](API.md)

**"Something is broken in production."**
[README.md#health-endpoint](../README.md#get-health) →
[README.md#token-lifetime-and-renewal](../README.md#token-lifetime-and-renewal) →
[ARCHITECTURE.md#health-model](ARCHITECTURE.md#health-model)

---

## The three things to know

If you read nothing else:

1. **Only `BackupStore` decides whether to encrypt; only `PCloudClient` talks to
   pCloud.** Changing code outside those boundaries risks bypassing encryption.
2. **pCloud rejects chunked uploads** — every upload needs an exact
   `Content-Length`, which is why `containerSize()` must stay exact.
3. **Upload streams must be `pull`-based.** A `start`-based stream buffers the
   entire backup in RAM. This was a real bug; `test/backpressure.test.js` guards
   it.

Full list: [CONTRIBUTING.md#invariants](CONTRIBUTING.md#invariants).

---

## Keeping docs honest

The code is the source of truth. If a document disagrees with the code, the
document is wrong — fix it in the same change that altered the behaviour.

| If you changed… | Update… |
| --- | --- |
| observable behaviour, config, or an endpoint | [../README.md](../README.md) |
| a function signature or contract | [API.md](API.md) |
| a design decision or data flow | [ARCHITECTURE.md](ARCHITECTURE.md) |
| the test layout or the mock | [TESTING.md](TESTING.md) |
| conventions or invariants | [CONTRIBUTING.md](CONTRIBUTING.md) |
| orientation or the file map | [../AGENTS.md](../AGENTS.md) |
