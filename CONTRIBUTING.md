# Contributing to AI Capsule

Thank you for helping harden **AI Capsule**. Because this project enforces deterministic network, filesystem, and runtime invariants, every contribution must satisfy the repository's strict engineering policies.

## Engineering Rules

1. **100% English & Pure-ASCII Codebase**
   - All documentation, comments, identifiers, error messages, and test fixtures must be written in English.
   - To test non-English script detection (such as Cyrillic filtering in `content-guard.py`), construct test inputs dynamically via `\u04xx` escape sequences rather than embedding non-ASCII literals in source files. CI enforces this automatically.
2. **Zero Hardcoded Infrastructure or Secrets**
   - Never include real public IPv4/IPv6 addresses, real MAC addresses, real `/etc/machine-id` values, personal usernames, or provider credentials in code, tests, or commit messages.
   - Use RFC 5737 documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` templates for all configuration examples.
3. **Fail-Closed by Default**
   - Network rules (`nftables`), pre-flight checks (`bin/capsule-us`), IP vetting (`>= 3/4` independent sources), and encrypted backup routines (`age`) must fail closed on missing dependencies or ambiguous state.
   - The sole exception is the inner `content-guard.py` hook, which returns exit code `2` on policy matches and fails open (`0`) only on unexpected internal Python exceptions so a parser bug cannot corrupt an active user session.
4. **Verify Before Submitting**
   - Run `make test` locally and confirm all syntax checks, pure-ASCII checks, and unit tests pass.
   - For changes touching `containers/`, verify `./bin/capsule-us check` (`28/28 PASS`) and `./tests/e2e_and_killswitch.sh` against a live Docker daemon.
