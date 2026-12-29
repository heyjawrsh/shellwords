# shellwords

Splits a command line into words by `/bin/sh` quoting rules, and joins words back into a line that splits to the same words. Tested with Blood 0.0.26.

    blood pkg add github:OWNER/blood-shellwords@v0.1.0

```blood
fn add_verbose(line: str) -> str {
    let words = shellwords.split(line) catch {
        shellwords.Error.UnterminatedQuote(at) => return "quote at byte $at is never closed",
        shellwords.Error.TrailingEscape(at) => return "nothing follows the backslash at byte $at",
    }
    words.push("-v")
    shellwords.join(words)
}
```

`cp "my file" b` gives `cp 'my file' b -v`, and `cp "my file` gives `quote at byte 3 is never closed`.

## What it does not do

- Expand variables, globs, `~` or command substitutions. `$HOME` stays `$HOME`.
- Recognise operators or comments. `a|b` and `#x` are ordinary words.
- Handle Bash-only syntax such as `$'...'`, or Windows quoting.
