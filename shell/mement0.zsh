# Mement0 shell integration for Zsh
# Add to ~/.zshrc: eval "$(mement0 init zsh)"

# 1. Transparently attach PTY capture proxy once per top-level interactive shell / tmux pane
if [[ -o interactive ]] && [[ -z "${MEMENT0_NO_PTY:-}" ]]; then
    if [[ -z "${MEMENT0_SESSION_ID:-}" ]] || { [[ -n "${TMUX_PANE:-}" ]] && [[ "${MEMENT0_WRAPPED_TMUX_PANE:-}" != "${TMUX_PANE}" ]]; }; then
        if command -v mement0 >/dev/null 2>&1; then
            __mement0_shell="${${ZSH_ARGZERO#-}:-zsh}"
            if [[ "$__mement0_shell" != /* ]] || [[ ! -x "$__mement0_shell" ]]; then
                __mement0_shell="$(command -v "$__mement0_shell" 2>/dev/null || command -v zsh 2>/dev/null || builtin printf '%s' "${SHELL:-zsh}")"
            fi
            exec mement0 session --shell "$__mement0_shell"
        fi
    fi
fi

# Capture per-session OSC authentication nonce into a non-exported variable and scrub from env
if [[ -n "${MEMENT0_SESSION_ID:-}" ]] && [[ -n "${MEMENT0_OSC_NONCE:-}" ]]; then
    typeset -g __mement0_osc_nonce="$MEMENT0_OSC_NONCE"
    unset MEMENT0_OSC_NONCE
    builtin printf '\e]7770;auth;%s\a' "$__mement0_osc_nonce"
fi

# 2. Ergonomic top-level commands
whatif() { command mement0 whatif "$@"; }
undo()   { command mement0 undo "$@"; }
redo()   { command mement0 redo "$@"; }
recall() { command mement0 recall "$@"; }
m0trace() { command mement0 trace "$@"; }

# 3. OSC 133 + private OSC 7770 semantic command boundary hooks
__mement0_b64() {
    builtin printf '%s' "$1" | command base64 -w0 2>/dev/null || builtin printf '%s' "$1" | command base64 | command tr -d '\n'
}

__mement0_preexec() {
    __MEMENT0_IN_CMD=1
    if [[ -n "${MEMENT0_SESSION_ID:-}" ]]; then
        local cwd_b64 cmd_b64
        cwd_b64="$(__mement0_b64 "$PWD")"
        cmd_b64="$(__mement0_b64 "$1")"
        if [[ -n "${__mement0_osc_nonce:-}" ]]; then
            builtin printf '\e]7770;start;%s;%s;%s\a' "$__mement0_osc_nonce" "$cwd_b64" "$cmd_b64"
        else
            builtin printf '\e]7770;start;%s;%s\a' "$cwd_b64" "$cmd_b64"
        fi
    fi
    builtin printf '\e]133;C\a'
}

__mement0_precmd() {
    local exit_code=$?
    if [[ "${__MEMENT0_IN_CMD:-0}" -eq 1 ]]; then
        builtin printf '\e]133;D;%d\a' "$exit_code"
        __MEMENT0_IN_CMD=0
    fi
    builtin printf '\e]133;A\a'
}

autoload -Uz add-zsh-hook
add-zsh-hook preexec __mement0_preexec
add-zsh-hook precmd __mement0_precmd

# 4. Selective automatic `undo` tracking via ZLE accept-line (enabled when MEMENT0_AUTO_UNDO=1)
if [[ "${MEMENT0_AUTO_UNDO:-0}" == "1" ]]; then
    if (( $+widgets[accept-line] )) && [[ "${widgets[accept-line]}" != "user:__mement0_accept_line" ]]; then
        zle -A accept-line __mement0_orig_accept_line
    fi
    __mement0_accept_line() {
        local line="$BUFFER"
        if [[ -n "$line" ]] \
            && [[ "$line" != [[:space:]]* ]] \
            && [[ "$line" != *[\$\`\(\)\{\}\~\*\?\^\#]* ]] \
            && [[ "$line" != *'['* ]] \
            && [[ "$line" != *']'* ]] \
            && [[ "$line" != *$'\n'* ]]; then
            local -a __mement0_words
            __mement0_words=(${(z)line})
            local first_word="${__mement0_words[1]:-}"
            if [[ -n "$first_word" ]] \
                && [[ "$(whence -w -- "$first_word" 2>/dev/null)" == *": command" ]] \
                && command mement0 classify -- "$line" >/dev/null 2>&1; then
                if [[ "$line" != *[\|\>\<\;\&]* ]]; then
                    BUFFER="command mement0 trace --cmd-display=${(q)line} -- ${line}"
                else
                    local __mement0_zsh="${${ZSH_ARGZERO#-}:-zsh}"
                    if [[ "$__mement0_zsh" != /* ]] || [[ ! -x "$__mement0_zsh" ]]; then
                        __mement0_zsh="$(command -v zsh 2>/dev/null || builtin printf '%s' zsh)"
                    fi
                    BUFFER="command mement0 trace --cmd-display=${(q)line} -- ${(q)__mement0_zsh} -fc ${(q)line}"
                fi
            fi
        fi
        if (( $+widgets[__mement0_orig_accept_line] )); then
            zle __mement0_orig_accept_line
        else
            zle .accept-line
        fi
    }
    zle -N accept-line __mement0_accept_line
fi
