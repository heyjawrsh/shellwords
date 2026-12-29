# Release gate

From the repo root: `acceptance/run.sh .`, or for a release `acceptance/run.sh . --install-source "$PWD@v0.1.0"` (a local tag).
A hosted tag is `--install-source github:owner/name@TAG`. Exit 0 means no check failed; SKIPPED is not a pass.
Needs Blood 0.0.26, Python 3, Git, `/bin/sh` and `/bin/dash`. If a signature changes, edit LIBRARY BOUNDARY in `driver.blood.in`.

- **gates**: `blood check`, `lint` and `test` succeed, with at least one test.
- **no-ffi-no-caps**: no dependencies, FFI, capabilities or grants, and no `extern` or `std.os.Libc` in the source.
- **split-vs-sh**: `split` agrees with `/bin/sh` and `/bin/dash` on generated lines that cannot run anything.
- **split-literals**: `$`, globs, `#` and operators are ordinary characters; newline is a blank.
- **split-errors**: bad lines fail with the right variant and byte offset.
- **quote-join-vs-shlex**: `quote` and `join` match Python's `shlex` byte for byte.
- **round-trip**: `split(join(words))` returns `words`, and both shells read the joined line the same way.
- **install-from-tag**: a new project adds the library from a Git tag, builds, and gets the same answers.
