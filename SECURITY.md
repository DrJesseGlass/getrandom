# Security

This is a fork of [rust-random/getrandom](https://github.com/rust-random/getrandom)
carrying one small patch: an opt-in `ic` backend for Internet Computer
canisters (`src/backends/internet_computer.rs`), where no synchronous
source of system randomness exists. Everything else is upstream's code,
unchanged.

**The `ic` backend is not a source of randomness.** It returns
deterministic bytes: splitmix64 seeded from the subnet time, the
instruction counter and the requested length. Anyone who can see the call
can compute them. It exists so that dependencies which call `getrandom`
for non-security purposes (hash map seeds, ML inference) build and run in
a canister. Keys, nonces, tokens and anything else an attacker must not
guess need the management canister's `raw_rand`, not this crate.

## Reporting a vulnerability

Report a problem in the patch privately, not in a public issue or pull
request:

    https://github.com/DrJesseGlass/getrandom/security/advisories/new

That form opens a draft advisory only the maintainer and you can see. Say
what you found, how to reproduce it, and which tag and
`getrandom_backend` it needs. Expect an acknowledgement within a week.

A vulnerability in upstream's code goes to upstream, which can fix it for
everyone:
https://github.com/rust-random/getrandom/security/advisories/new

A bug in the patch that is not a security problem is an ordinary issue:
https://github.com/DrJesseGlass/getrandom/issues/new/choose

## What counts

The fork's promise is that it is upstream plus the patch, and that the
patch does nothing unless a build asks for it with
`--cfg getrandom_backend="ic"`. Anything that breaks that promise is in
scope, in particular:

- a build without that cfg that behaves differently from upstream at the
  commit the fork is based on, on any target;
- the `ic` backend selected by anything other than that cfg (a feature, a
  target default, a dependency's choice);
- the `ic` backend returning `Ok` with any byte of the buffer left
  unwritten, writing outside it, or trapping;
- bytes that differ between replicas executing the same message, which
  would break the canister's consensus rather than its secrecy;
- a `determinism-*` tag whose contents are not upstream's at the base it
  names plus this patch;
- the fork sitting behind an upstream release that fixes a vulnerability.

## What does not

- The `ic` backend's output being predictable, repeatable or biased. That
  is what it is documented to be, above and in the module itself. A
  canister that derives a secret from it has the bug; report it to that
  canister.
- A vulnerability in any other backend or in the crate's shared code. That
  is upstream's (link above); the fix arrives here by syncing.
- A dependency advisory with no reachable path in this code. The patch
  adds one dependency, `ic-cdk`, and calls two functions of it (`time`,
  `instruction_counter`). Dependabot files advisories
  (`.github/dependabot.yml`); if you believe a path exists, that is a
  report.
- A vulnerability in a canister or crate that uses this fork, unless the
  fork is the cause.

## Supported versions

Only the latest `determinism-*` tag. The fork is not on crates.io, where
the name `getrandom` is upstream's; it is taken as a git dependency or
through `[patch.crates-io]`, pinned to a tag. Older tags are not patched.

## How a fix ships

A fix is a new tag: upstream's fixed release with the patch reapplied, or
a corrected patch on the same base. Nothing reaches a consumer until it
moves its pin to that tag, and for a canister that changes the module
hash, so each ships it by its own release path. The advisory is published,
with credit to the reporter if wanted, once the tag exists and the known
consumers have had the chance to take it.
