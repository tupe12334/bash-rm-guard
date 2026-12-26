# bash-rm-guard

A Claude Code `PreToolUse` hook for the `Bash` tool. It denies a command that
runs `rm` with `-r`, `-R`, `-f` or a long form of them, when a path can become
empty or the root because a variable or a command substitution in it is empty.
The denial says how to rewrite the command.

Rule: a recursive or forced `rm` whose target has an expansion that is not
guarded with `:?`.

Deny:

```sh
for d in a b; do [ -d "$B/$d" ] && rm -rf "$B/$d"; done
rm -rf "$HOME/.cache/x/y"
rm -rf "$(dirname $(find /var/folders -name r | head -1))"
```

Allow:

```sh
rm -rf "${B:?}/${d:?}"
rm -rf /home/me/.cache/x/y
echo 'rm -rf "$B/$d"'
```

The text inside a quoted string, a heredoc body or a commit message is not a
command, so it is allowed.

## Not covered

- `sudo rm`
- `xargs rm`
- `find -exec rm`
- `bash -c '...'`
- options hidden in an expansion, such as `rm $FLAGS "$x"`
- a command that the bash grammar cannot parse (it is allowed)

## Behavior

- A command that is not `Bash`, cannot be parsed, or fails inside the hook is
  allowed. The hook exits 0 and prints nothing.
- No options, no configuration.

## Use

Build the release binary and register it as a `PreToolUse` hook with matcher
`Bash`:

```sh
cargo build --release
```

The binary is `target/release/bash-rm-guard`.

## Test

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The tests parse commands. They never run `rm`.

## See also

- [moadim](https://moadim.io/) — loop engineering: build, schedule & run agent loops.

## License

MIT. See `LICENSE`.
