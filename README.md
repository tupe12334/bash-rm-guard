# bash-rm-guard

A Claude Code `PreToolUse` hook for the `Bash` tool. It denies a command that
runs `rm`, with or without options, when a path can become
empty or the root because a variable or a command substitution in it is empty.
The denial says how to rewrite the command.

Rule: a direct `rm` whose operand starts, after an opening quote, with an unguarded
expansion, when:

1. the expansion is a variable (`$X`, `${X}`, `${X:-y}`) and the next
   character, after an optional closing quote, is `/`, or
2. the expansion is a command substitution (`$(...)` or backticks).

`${X:?}` is a guard: a value that is unset or empty is an error. The denial
rewrites each unguarded variable of the operand to `${NAME:?}`, in quotes when
the variable had none. A command
substitution cannot be rewritten, so the denial asks for a literal path.

The rule comes from the text of Claude Code 2.1.325. Its check says that when
`$X` is unset or empty, a target such as `$X/*` becomes `/*`, and that a target
that cannot expand to the filesystem root is not checked.

Deny:

```sh
for d in a b; do [ -d "$B/$d" ] && rm -rf "$B/$d"; done
rm -rf "$HOME/.cache/x/y"
rm -rf "$(dirname $(find /var/folders -name r | head -1))"
rm $sha/$s-$w.png
```

Allow:

```sh
rm -rf "${B:?}/${d:?}"
rm -rf /home/me/.cache/x/y
echo 'rm -rf "$B/$d"'
```

A path such as `/bin/rm` counts as `rm`.

Claude Code also splits the raw command at `;`, `|`, `&` and line breaks, with no
regard for quotes. So the hook denies a part that starts with `rm` and names a
path such as `$X/*`, also in a quoted string or a commit message. Heredoc bodies
are left out.

Rule 3: an `rm` or `rmdir` whose literal target is the working directory of the
hook event, or an ancestor of it, is denied. A relative target such as `.`, `..`
or `./x` is resolved lexically, and a leading unquoted `~` becomes `HOME`. A
literal `cd` earlier in the same command moves the directory for later
commands, and a `cd` in a subshell is tracked too. A word with an expansion or a
glob is not checked. The denial says to run `cd <parent of the target>` alone
as its own Bash call, then the `rm` in a second call, or to leave the directory
in place if the `rm` is denied again. Without a `cwd` in the event, rule 3 does
not deny. The forms under Not covered also apply to rule 3.

## Not covered

The first two below are covered only for a path such as `$X/*`.

- `command rm` and `sudo rm`
- `xargs rm`
- `find -exec rm`
- `bash -c '...'`

## Rule 2: forms that ask for approval

Claude Code asks for approval for some commands. Rule 2 denies two forms:

1. A command substitution whose body is a list (`||` or `&&`) that holds a
   subshell. Example: `echo $(true || (date +%s))`. This is valid bash. It was
   found by headless probes of Claude Code 2.1.325 and by the owner's prompts.
2. A command that the tree-sitter bash grammar rejects with a syntax error, and
   that `bash --norc --noprofile -n` also rejects. The smallest such form is a
   line that starts with `|` after a line break:

```sh
a
| b
```

The message for form 2 says that bash cannot parse the command, so it would
fail. It says to check it with `bash -n`, and that a line cannot start with `|`.
The message for form 1 says that a command substitution runs a subshell after
`||` or `&&`, and to put the lines in a script file or split the command.

The bash check runs `bash` from `PATH` with `BASH_ENV` and `ENV` removed, and
its output sent to null. If bash is missing, cannot start, or does not finish in
2 seconds, the command is allowed. In a test, `bash -n` did not run a `BASH_ENV`
file, so the removal is a guard, not a proven need. On bash older than 4, such as macOS /bin/bash 3.2, `zsh -f -n` also denies a command it rejects.

Evidence for form 1 came from 20 headless sessions. Candidate 4 gave the
approval phrase twice. Candidate 15 gave it once in two runs. Candidate 3 has
the same tree shape but gave a different refusal, so it is not counted. The
headless model paraphrases refusals, so this evidence is weak.

Rule 1 allows a command it cannot parse. Rule 2 denies some of those.

## Behavior

- A command that is not `Bash` is allowed. The hook exits 0 and prints nothing.
- A command that a check fails on, such as a panic or a `bash -n` that cannot
  run, is not blocked. The hook says so on stderr and exits 1.
- Rule 2 denies a command substitution with a subshell after `||` or `&&`, and a
  command that the tree and `bash -n` both reject.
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
