# bash-rm-guard

A Claude Code `PreToolUse` hook for the `Bash` tool. It denies a command that
runs `rm` with `-r`, `-R`, `-f` or a long form of them, when a path can become
empty or the root because a variable or a command substitution in it is empty.
The denial says how to rewrite the command.

Rule: a direct `rm` with `-r`, `-R`, `-f` or a long form (`--recursive`,
`--force`) whose operand starts, after an opening quote, with an unguarded
expansion, when:

1. the expansion is a variable (`$X`, `${X}`, `${X:-y}`) and the next
   character, after an optional closing quote, is `/`, or
2. the expansion is a command substitution (`$(...)` or backticks).

`${X:?}` is a guard: a value that is unset or empty is an error. The denial
rewrites each unguarded variable of the operand to `${NAME:?}`. A command
substitution cannot be rewritten, so the denial asks for a literal path.

The rule comes from the text of Claude Code 2.1.325. Its check says that when
`$X` is unset or empty, a target such as `$X/*` becomes `/*`, and that a target
that cannot expand to the filesystem root is not checked.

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
command, so it is allowed. A path such as `/bin/rm` counts as `rm`.

## Not covered

- `command rm`
- `sudo rm`
- `xargs rm`
- `find -exec rm`
- `bash -c '...'`
- options hidden in an expansion, such as `rm $FLAGS "$x"`

## Rule 2: a command the bash grammar cannot parse

Claude Code asks for approval when it cannot parse a command. The hook denies
such a command. The rule denies a command when the bash syntax tree has a
syntax error anywhere. The smallest form:

```sh
a
| b
```

The denial says to put the lines in a script file and run it, or to pass
values to `jq` with `--arg` and a single-quoted filter.

The signal is the tree-sitter error. The rule comes from the text of Claude
Code 2.1.325, as the owner read it. It was not run against Claude Code. The
`tests/unparsed.rs` checks 32 valid commands that must pass. A one-time scratch
check parsed 150 commands from the tests of this repository and of
`gh-pr-merge-hook`, plus 25 more. None of the 149 valid ones was denied. The
one error was invalid bash.

Rule 1 allows a command it cannot parse. Rule 2 denies that command.

## Behavior

- A command that is not `Bash`, or that fails inside the hook, is allowed. The
  hook exits 0 and prints nothing.
- A command with a syntax error is denied by rule 2.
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

## License

MIT. See `LICENSE`.
