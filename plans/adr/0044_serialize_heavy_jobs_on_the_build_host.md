# ADR 0044 — Serialize heavy jobs on the build host

## Status

Accepted.

## Why

Concurrent builds, Android emulators and 4 GiB derivations have exhausted
the build host's memory. Asking each developer to remember a lock command
leaves ordinary entry points exposed to the same failure.

## Decision

Provide one command, `ci/heavy COMMAND [ARG ...]`. On Linux, serialize
jobs across checkouts with the existing flock on
`/tmp/keptino-heavy.lock`. Acquire it before measuring available memory.
When a systemd user manager is available, run the command and its children
in a transient scope. Set MemoryMax to the smaller of two thirds of total
RAM and three quarters of available RAM. Set MemoryHigh to 90% of that
ceiling. Allow half the CPUs available to the caller, with a minimum of
one CPU. Preserve the command's streams, arguments and exit status.

Route the CI gate, Android Gradle and native builds, interop checks, managed
emulator runs, RustFS checks and heavy Linux setup steps through the runner.
A nested build shares the enclosing job's lock and scope. Stop any processes
remaining in the scope before releasing the lock, including on cancellation.

## Limits

Without a Linux systemd user manager, the flock still serializes foreground
commands. Scope limits and daemon cleanup require the manager. A failure
to start a requested scope fails the job. On other platforms, execute the
command directly. An already running emulator remains its caller's
responsibility.

## Acceptance

Start two competing jobs and verify that the second waits. Run a Gradle
build that invokes the native build, checking that both use the same scope.
Cancel a job and leave a daemon behind on normal exit. In both cases the
scope must be empty before another job takes the lock. Repeat contention
and nesting with the user manager unavailable. Verify that binary input
and output, literal arguments and a failing command's status survive.
