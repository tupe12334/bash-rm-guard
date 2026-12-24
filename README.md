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

## Rule 2: a command bash cannot parse

Claude Code asks for approval when it cannot parse a command. The hook denies
a command when both are true:

1. the bash syntax tree from tree-sitter has a syntax error, and
2. `bash --norc --noprofile -n` rejects the command. This runs no command.

Some valid bash gives a tree-sitter error. Condition 2 lets that pass. The
smallest denied form is a line that starts with `|` after a line break:

```sh
a
| b
```

`bash -n` also rejects the owner's case. Its cause is a line that starts with
`|`, not the quotes. The denial says that bash cannot parse the command, so it
would fail. It says to check it with `bash -n`. It says that a line cannot start
with `|`: end the line before it with `|`, or put the lines in a script file.

Rule 2 runs `bash` from `PATH` with `BASH_ENV` and `ENV` removed, and its
output sent to null. If bash is missing, cannot start, or does not finish in 2
seconds, the command is allowed. The check runs only when the tree has an error.
In a test, `bash -n` did not run a `BASH_ENV` file, so the removal is a guard,
not a proven need.

The rule follows the text of Claude Code 2.1.325, as the owner read it. It was
not run against Claude Code.

Rule 1 allows a command it cannot parse. Rule 2 denies a command that bash
cannot parse either.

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
