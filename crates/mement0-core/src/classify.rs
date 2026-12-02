use crate::config::UndoConfig;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandAction {
    /// Run natively inside the shell without wrapping.
    Bypass(&'static str),
    /// Safe to wrap with `mement0 trace -- sh -c <cmd>` (or direct exec).
    Track,
}

/// Lightweight shell-aware command classifier for selective auto-undo tracking.
///
/// Goals:
/// - Never wrap shell-state mutations (`cd`, `export`, `FOO=1`, `alias`, `source`, background `&`).
/// - Never wrap privileged/SUID/container commands (`sudo`, `podman`, `docker`, `fusermount3`).
/// - Never wrap full-screen TUIs (`vim`, `htop`, `tmux`, `less`, `ssh`).
/// - Never wrap shell expansions/subshells/substitutions (`$VAR`, `$(...)`, `` `...` ``, `<(...)`, `((...))`, `[[...]]`).
/// - Never wrap read-only inspection commands (`ls`, `cat`, `rg`) unless they redirect to a file (`>`).
/// - Track external mutating commands (`rm`, `mv`, `cp`, `sed`, `chmod`, `tar`, `python`, etc.)
///   and pure commands with file-creating output redirections (`echo hi > file.txt`).
pub fn classify_command(cmd_line: &str, cfg: &UndoConfig) -> CommandAction {
    let trimmed = cmd_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return CommandAction::Bypass("empty_or_comment");
    }

    // Do not wrap multi-line heredocs or control structures that may mutate shell state
    if trimmed.contains('\n') {
        return CommandAction::Bypass("multiline_or_heredoc");
    }

    // Parse into shell tokens respecting quotes, escapes, and unquoted `#` comments
    let tokenized = match tokenize_shell(trimmed) {
        Some(t) => t,
        None => return CommandAction::Bypass("unbalanced_quotes"),
    };

    if tokenized.tokens.is_empty() {
        return CommandAction::Bypass("empty_or_comment");
    }

    if let Some(reason) = tokenized.bypass_reason {
        return CommandAction::Bypass(reason);
    }

    let tokens = tokenized.tokens;

    if tokens
        .iter()
        .any(|t| matches!(t, Token::Op(op) if op == "<<"))
    {
        return CommandAction::Bypass("multiline_or_heredoc");
    }

    // Detect background jobs (`&` operator at end or middle, excluding `&&`, `>&`, `<&`, `&>`, `&>>`)
    if tokens
        .iter()
        .any(|t| matches!(t, Token::Op(op) if op == "&"))
    {
        return CommandAction::Bypass("background_job");
    }

    // Detect function definitions that may touch shell state
    if tokens
        .iter()
        .any(|t| matches!(t, Token::Word(w) if w == "function" || w.ends_with("()")))
    {
        return CommandAction::Bypass("function_definition");
    }

    let bypass_set: HashSet<&str> = cfg.bypass_commands.iter().map(String::as_str).collect();

    // Shell-state-mutating builtins that must NEVER be wrapped in a subshell
    const SHELL_STATE_BUILTINS: &[&str] = &[
        "cd",
        "chdir",
        "pushd",
        "popd",
        "dirs",
        "export",
        "unset",
        "local",
        "typeset",
        "declare",
        "readonly",
        "alias",
        "unalias",
        "source",
        ".",
        "eval",
        "exec",
        "exit",
        "logout",
        "return",
        "fg",
        "bg",
        "jobs",
        "wait",
        "disown",
        "set",
        "setopt",
        "unsetopt",
        "shopt",
        "ulimit",
        "umask",
        "hash",
        "rehash",
        "read",
        "trap",
        "bind",
        "bindkey",
        "compdef",
        "autoload",
        "zstyle",
        "builtin",
        "command",
        "shift",
        "let",
        "[[",
        "emulate",
        "zle",
        "zmodload",
        "enable",
        "fc",
        "getopts",
        "suspend",
        "vared",
        "zparseopts",
        "zpty",
        "zsocket",
    ];

    // Privileged / SUID / TUI / Mement0 wrappers that must ALWAYS bypass even with redirections
    const ALWAYS_BYPASS: &[&str] = &[
        "sudo",
        "doas",
        "su",
        "pkexec",
        "passwd",
        "mount",
        "umount",
        "podman",
        "docker",
        "distrobox",
        "bwrap",
        "flatpak",
        "fusermount",
        "fusermount3",
        "vim",
        "nvim",
        "vi",
        "nano",
        "emacs",
        "hx",
        "helix",
        "htop",
        "btop",
        "top",
        "less",
        "more",
        "man",
        "tmux",
        "screen",
        "zellij",
        "ssh",
        "mosh",
        "sftp",
        "fzf",
        "lazygit",
        "whatif",
        "undo",
        "redo",
        "recall",
        "m0trace",
        "mement0",
    ];

    let has_file_output_redirect = has_file_creating_redirect(&tokens);

    // Split into pipeline/list segments separated by `&&`, `||`, `;`, `|`
    let segments = split_segments(&tokens);
    let mut saw_trackable_segment = false;

    for seg in segments {
        let mut idx = 0;
        let mut has_leading_assign = false;
        let mut saw_env_prefix = false;

        let cmd_word: Option<&str> = loop {
            if idx >= seg.len() {
                break None;
            }

            // Skip redirection operator + target word pairs anywhere before the command word
            if let Token::Op(op) = &seg[idx] {
                if is_redirect_op(op) {
                    idx += 1;
                    if idx < seg.len() && matches!(seg[idx], Token::Word(_)) {
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
                continue;
            }

            let Token::Word(w) = &seg[idx] else {
                idx += 1;
                continue;
            };

            if is_append_assignment(w) {
                return CommandAction::Bypass("shell_var_assignment");
            }
            if is_env_assignment(w) {
                has_leading_assign = true;
                idx += 1;
                continue;
            }

            let base = basename(w);

            // Inspect the actual command behind common prefix modifiers
            match base {
                "!" | "nohup" | "noglob" | "nocorrect" => {
                    idx += 1;
                    continue;
                }
                "time" => {
                    idx += 1;
                    while idx < seg.len() {
                        if let Token::Word(arg) = &seg[idx] {
                            if arg == "--" {
                                idx += 1;
                                break;
                            }
                            if matches!(arg.as_str(), "-f" | "-o" | "--format" | "--output") {
                                idx += 2;
                                continue;
                            }
                            if arg.starts_with('-') {
                                idx += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    continue;
                }
                "nice" => {
                    idx += 1;
                    while idx < seg.len() {
                        if let Token::Word(arg) = &seg[idx] {
                            if arg == "--" {
                                idx += 1;
                                break;
                            }
                            if matches!(arg.as_str(), "-n" | "--adjustment") {
                                idx += 2;
                                continue;
                            }
                            if arg.starts_with('-') {
                                idx += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    continue;
                }
                "env" => {
                    saw_env_prefix = true;
                    idx += 1;
                    while idx < seg.len() {
                        if let Token::Op(op) = &seg[idx] {
                            if is_redirect_op(op) {
                                idx += 1;
                                if idx < seg.len() && matches!(seg[idx], Token::Word(_)) {
                                    idx += 1;
                                }
                                continue;
                            }
                        }
                        if let Token::Word(arg) = &seg[idx] {
                            if arg == "--" {
                                idx += 1;
                                break;
                            }
                            if arg == "-S"
                                || arg == "--split-string"
                                || arg.starts_with("--split-string=")
                            {
                                return CommandAction::Bypass("env_split_string");
                            }
                            if matches!(arg.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
                                idx += 2;
                                continue;
                            }
                            if arg.starts_with('-') {
                                idx += 1;
                                continue;
                            }
                            if is_env_assignment(arg) {
                                idx += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    continue;
                }
                _ => break Some(base),
            }
        };

        let Some(cmd_word) = cmd_word else {
            // Pure variable assignment (`FOO=bar`) mutates shell state -> must bypass
            if has_leading_assign && !saw_env_prefix {
                return CommandAction::Bypass("shell_var_assignment");
            }
            continue;
        };

        // Shell control keywords
        if matches!(
            cmd_word,
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "for"
                | "while"
                | "until"
                | "do"
                | "done"
                | "case"
                | "esac"
                | "select"
                | "coproc"
                | "{"
                | "}"
                | "("
                | ")"
        ) {
            return CommandAction::Bypass("shell_compound");
        }

        if SHELL_STATE_BUILTINS.contains(&cmd_word) {
            return CommandAction::Bypass("shell_builtin");
        }

        if ALWAYS_BYPASS.contains(&cmd_word) {
            return CommandAction::Bypass("privileged_or_tui");
        }

        if !bypass_set.contains(cmd_word) {
            saw_trackable_segment = true;
        }
    }

    if saw_trackable_segment || has_file_output_redirect {
        CommandAction::Track
    } else {
        CommandAction::Bypass("read_only_or_bypassed")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Op(String),
}

struct TokenizedShell {
    tokens: Vec<Token>,
    bypass_reason: Option<&'static str>,
}

fn tokenize_shell(input: &str) -> Option<TokenizedShell> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut bypass_reason: Option<&'static str> = None;

    let flush_word = |cur: &mut String, tokens: &mut Vec<Token>| {
        if !cur.is_empty() {
            tokens.push(Token::Word(std::mem::take(cur)));
        }
    };

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == '$' {
                if chars.peek() == Some(&'(') {
                    bypass_reason.get_or_insert("command_substitution");
                } else {
                    bypass_reason.get_or_insert("shell_var_expansion");
                }
                cur.push(c);
            } else if c == '`' {
                bypass_reason.get_or_insert("command_substitution");
                cur.push(c);
            } else {
                cur.push(c);
            }
            continue;
        }

        match c {
            '#' if cur.is_empty() => {
                // Unquoted `#` at a word boundary starts a comment to end of line
                break;
            }
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '$' => {
                if chars.peek() == Some(&'(') {
                    bypass_reason.get_or_insert("command_substitution");
                } else {
                    bypass_reason.get_or_insert("shell_var_expansion");
                }
                cur.push(c);
            }
            '`' => {
                bypass_reason.get_or_insert("command_substitution");
                cur.push(c);
            }
            '(' | ')' => {
                bypass_reason.get_or_insert("subshell_or_group");
                cur.push(c);
            }
            '{' | '}' => {
                bypass_reason.get_or_insert("subshell_or_group");
                cur.push(c);
            }
            '[' if cur.is_empty() && chars.peek() == Some(&'[') => {
                chars.next();
                bypass_reason.get_or_insert("shell_compound");
                tokens.push(Token::Word("[[".into()));
            }
            ' ' | '\t' => flush_word(&mut cur, &mut tokens),
            ';' => {
                flush_word(&mut cur, &mut tokens);
                tokens.push(Token::Op(";".into()));
            }
            '|' => {
                flush_word(&mut cur, &mut tokens);
                if chars.peek() == Some(&'|') {
                    chars.next();
                    tokens.push(Token::Op("||".into()));
                } else {
                    tokens.push(Token::Op("|".into()));
                }
            }
            '&' => {
                flush_word(&mut cur, &mut tokens);
                if chars.peek() == Some(&'&') {
                    chars.next();
                    tokens.push(Token::Op("&&".into()));
                } else if chars.peek() == Some(&'>') {
                    chars.next();
                    if chars.peek() == Some(&'>') {
                        chars.next();
                        tokens.push(Token::Op("&>>".into()));
                    } else {
                        tokens.push(Token::Op("&>".into()));
                    }
                } else {
                    tokens.push(Token::Op("&".into()));
                }
            }
            '>' => {
                if chars.peek() == Some(&'(') {
                    bypass_reason.get_or_insert("process_substitution");
                }
                // Drop numeric fd prefix like `2>` before emitting redirect operator
                if !cur.is_empty() && cur.chars().all(|ch| ch.is_ascii_digit()) {
                    cur.clear();
                } else {
                    flush_word(&mut cur, &mut tokens);
                }
                if chars.peek() == Some(&'>') {
                    chars.next();
                    tokens.push(Token::Op(">>".into()));
                } else if chars.peek() == Some(&'|') {
                    chars.next();
                    tokens.push(Token::Op(">|".into()));
                } else if chars.peek() == Some(&'&') {
                    chars.next();
                    tokens.push(Token::Op(">&".into()));
                } else {
                    tokens.push(Token::Op(">".into()));
                }
            }
            '<' => {
                if chars.peek() == Some(&'(') {
                    bypass_reason.get_or_insert("process_substitution");
                }
                if !cur.is_empty() && cur.chars().all(|ch| ch.is_ascii_digit()) {
                    cur.clear();
                } else {
                    flush_word(&mut cur, &mut tokens);
                }
                if chars.peek() == Some(&'<') {
                    chars.next();
                    tokens.push(Token::Op("<<".into()));
                } else if chars.peek() == Some(&'&') {
                    chars.next();
                    tokens.push(Token::Op("<&".into()));
                } else if chars.peek() == Some(&'>') {
                    chars.next();
                    tokens.push(Token::Op("<>".into()));
                } else {
                    tokens.push(Token::Op("<".into()));
                }
            }
            _ => cur.push(c),
        }
    }

    if in_single || in_double {
        return None;
    }
    flush_word(&mut cur, &mut tokens);
    Some(TokenizedShell {
        tokens,
        bypass_reason,
    })
}

fn is_redirect_op(op: &str) -> bool {
    matches!(
        op,
        ">" | ">>" | ">|" | ">&" | "&>" | "&>>" | "<" | "<&" | "<>"
    )
}

fn is_fd_dup_target(target: &str) -> bool {
    if target == "-" {
        return true;
    }
    if !target.is_empty() && target.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if let Some(digits) = target.strip_suffix('-') {
        return !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn has_file_creating_redirect(tokens: &[Token]) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        let Token::Op(op) = tok else {
            continue;
        };
        match op.as_str() {
            ">" | ">>" | ">|" | "&>" | "&>>" | "<>" => return true,
            ">&" => {
                // `2>&1`, `>&2`, `>&-` are fd duplications/closes, NOT file-creating redirects;
                // `>&file` redirects stdout+stderr to a file.
                if let Some(Token::Word(target)) = tokens.get(i + 1) {
                    if !is_fd_dup_target(target) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn split_segments(tokens: &[Token]) -> Vec<&[Token]> {
    let mut segs = Vec::new();
    let mut start = 0;
    for (i, t) in tokens.iter().enumerate() {
        if let Token::Op(op) = t {
            if matches!(op.as_str(), "&&" | "||" | ";" | "|") {
                if i > start {
                    segs.push(&tokens[start..i]);
                }
                start = i + 1;
            }
        }
    }
    if start < tokens.len() {
        segs.push(&tokens[start..]);
    }
    segs
}

fn is_valid_ident(k: &str) -> bool {
    !k.is_empty()
        && k.chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_env_assignment(word: &str) -> bool {
    if let Some((k, _)) = word.split_once('=') {
        is_valid_ident(k)
    } else {
        false
    }
}

fn is_append_assignment(word: &str) -> bool {
    if let Some((k, _)) = word.split_once("+=") {
        is_valid_ident(k)
    } else {
        false
    }
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_commands_accurately() {
        let cfg = UndoConfig::default();

        assert_eq!(
            classify_command("rm -rf build/", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("sed -i 's/a/b/g' src/main.rs", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("echo hello > config.toml", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("FOO=1 python3 script.py", &cfg),
            CommandAction::Track
        );

        // Must bypass
        assert!(matches!(
            classify_command("cd /tmp", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("export PATH=$PATH:/opt/bin", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("FOO=bar", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("sudo pacman -Syu", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("vim src/main.rs", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("npm run dev &", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("ls -la", &cfg),
            CommandAction::Bypass(_)
        ));
        assert!(matches!(
            classify_command("cd foo && rm bar", &cfg),
            CommandAction::Bypass(_)
        ));
    }

    #[test]
    fn handles_redirections_prefixes_substitutions_and_comments() {
        let cfg = UndoConfig::default();

        // Leading redirections must still inspect the real command word
        assert!(matches!(
            classify_command(">out sudo rm -rf /tmp/x", &cfg),
            CommandAction::Bypass("privileged_or_tui")
        ));
        assert!(matches!(
            classify_command("2>/dev/null cd /tmp", &cfg),
            CommandAction::Bypass("shell_builtin")
        ));
        assert_eq!(
            classify_command("</dev/null rm foo", &cfg),
            CommandAction::Track
        );

        // Prefix modifiers
        assert!(matches!(
            classify_command("time sudo pacman -Syu", &cfg),
            CommandAction::Bypass("privileged_or_tui")
        ));
        assert!(matches!(
            classify_command("env FOO=1 sudo bash", &cfg),
            CommandAction::Bypass("privileged_or_tui")
        ));
        assert!(matches!(
            classify_command("! cd /tmp", &cfg),
            CommandAction::Bypass("shell_builtin")
        ));
        assert!(matches!(
            classify_command("nice -n 10 vim file.txt", &cfg),
            CommandAction::Bypass("privileged_or_tui")
        ));
        assert_eq!(
            classify_command("nohup rm -rf dist/", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("noglob rm foo.txt", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("nocorrect mv a b", &cfg),
            CommandAction::Track
        );

        // FD duplications vs file-creating redirects
        assert!(matches!(
            classify_command("ls 2>&1", &cfg),
            CommandAction::Bypass("read_only_or_bypassed")
        ));
        assert!(matches!(
            classify_command("ls >&2", &cfg),
            CommandAction::Bypass("read_only_or_bypassed")
        ));
        assert!(matches!(
            classify_command("ls <&0", &cfg),
            CommandAction::Bypass("read_only_or_bypassed")
        ));
        assert_eq!(
            classify_command("ls >& out.log", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("ls &> out.log", &cfg),
            CommandAction::Track
        );

        // Shell substitutions, variables, subshells, arrays, append assignments
        assert!(matches!(
            classify_command("rm -rf \"$dir/\"", &cfg),
            CommandAction::Bypass("shell_var_expansion")
        ));
        assert!(matches!(
            classify_command("rm $(cat list.txt)", &cfg),
            CommandAction::Bypass("command_substitution")
        ));
        assert!(matches!(
            classify_command("rm `cat list.txt`", &cfg),
            CommandAction::Bypass("command_substitution")
        ));
        assert!(matches!(
            classify_command("diff <(ls a) <(ls b)", &cfg),
            CommandAction::Bypass("process_substitution")
        ));
        assert!(matches!(
            classify_command("ARR=(1 2 3)", &cfg),
            CommandAction::Bypass("subshell_or_group")
        ));
        assert!(matches!(
            classify_command("FOO+=bar", &cfg),
            CommandAction::Bypass("shell_var_assignment")
        ));
        assert!(matches!(
            classify_command("(( x++ ))", &cfg),
            CommandAction::Bypass("subshell_or_group")
        ));
        assert!(matches!(
            classify_command("[[ -f foo ]]", &cfg),
            CommandAction::Bypass("shell_compound")
        ));
        assert!(matches!(
            classify_command("{ rm a; rm b; }", &cfg),
            CommandAction::Bypass("subshell_or_group")
        ));

        // Missing builtins & wrappers
        for cmd in [
            "shift 1",
            "chdir /tmp",
            "let x=1",
            "emulate -L zsh",
            "zle -N foo",
            "zmodload zsh/stat",
            "m0trace rm foo",
        ] {
            assert!(
                matches!(classify_command(cmd, &cfg), CommandAction::Bypass(_)),
                "expected bypass for `{}`",
                cmd
            );
        }

        // Unquoted comments stripped at word boundary; single-quoted `$` stays literal
        assert_eq!(
            classify_command("rm foo # ignore $(subshell)", &cfg),
            CommandAction::Track
        );
        assert_eq!(
            classify_command("sed -i 's/$a/b/' file.txt", &cfg),
            CommandAction::Track
        );
    }
}
