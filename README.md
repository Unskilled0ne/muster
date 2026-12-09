> **Moved.** This guard is now `muster` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# muster

**Dynamic dispatch gated by an action allowlist — unsafe reflection proven blocked both ways in CI.**

A naive router or RPC endpoint maps a request string to a method with
`getattr(handler, name)()`. If `name` comes from the client it can name a method
never meant to be called remotely — an internal `delete_everything` — or traverse
Python's object model through dunder attributes (`__class__`, `__init__`,
`__globals__`) toward arbitrary code (CWE-470, unsafe reflection). `muster` shows
raw dispatch doing both, then shows an explicit allowlist refusing them — on every
push.

```
dispatch_unsafe(handler, "delete_everything")   ─► runs it, data destroyed       → RCE-ish (the risk)
dispatch_unsafe(handler, "__class__")             ─► reaches the type (traversal)   → GADGET FOOTHOLD (the risk)
dispatch_safe(  handler, "delete_everything", {"list_items","view_item"})  ─► ActionNotAllowed  → BLOCKED
dispatch_safe(  handler, "__class__", …)          ─► ActionNotAllowed (dunder)      → BLOCKED
dispatch_safe(  handler, "list_items", {…})       ─► ["a","b"]                       → OK
```

## How it works

[`muster.py`](muster.py):

- **`dispatch_safe(handler, name, allowed, *args)`** — refuses unless `name` is in
  the caller's `allowed` set, refuses any `__dunder__` name even if allowlisted by
  mistake, and refuses a non-callable attribute; only then calls the method.
- **`dispatch_unsafe`** — `getattr(handler, name)(*args)`, included only to
  demonstrate the abuse.

## Run it

Requires Docker.

```bash
bash tests/run_dispatch.sh
```

Expected tail:

```
 muster unsafe reflection: 8 passed, 0 failed
```

## Layout

```
muster.py            dispatch_safe (allowlist + dunder/callable guard) + dispatch_unsafe (the demo)
tests/test_muster.py the two-way proof (raw dispatch runs delete_everything + reaches __class__, then refused; legit actions run)
tests/run_dispatch.sh runs it in a pinned Python image
.github/workflows/   CI: the dispatch proof + shellcheck
```

## Limits (what this does and does not prove)

- **Allowlist by explicit mapping, ideally not by attribute name at all.** The
  most robust router maps request strings to functions via a `dict`
  (`{"list": list_items}`), so client input never touches `getattr`. The
  allowlist here is the minimal fix when you must use reflection.
- **Validate arguments too.** Gating *which* method runs doesn't validate *what*
  it's called with; still type- and bounds-check the arguments (companion
  `stencil` mass-assignment repo).
- **Authorize per action.** Being on the allowlist means callable, not
  authorized — check the caller may perform this action on this object (companion
  `warrant` repo).
- **`dispatch_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
