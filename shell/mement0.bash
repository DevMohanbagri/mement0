# Mement0 shell integration for Bash
# Add to ~/.bashrc: eval "$(mement0 init bash)"

# 1. Transparently attach PTY capture proxy once per top-level interactive shell / tmux pane
if [[ $- == *i* ]] && [[ -z "${MEMENT0_NO_PTY:-}" ]]; then
    if [[ -z "${MEMENT0_SESSION_ID:-}" ]] || { [[ -n "${TMUX_PANE:-}" ]] && [[ "${MEMENT0_WRAPPED_TMUX_PANE:-}" != "${TMUX_PANE}" ]]; }; then
        if command -v mement0 >/dev/null 2>&1; then
            exec mement0 session --shell "${BASH:-bash}"
        fi
    fi
fi

# Capture per-session OSC authentication nonce into a non-exported variable and scrub from env
if [[ -n "${MEMENT0_SESSION_ID:-}" ]] && [[ -n "${MEMENT0_OSC_NONCE:-}" ]]; then
    declare +x __mement0_osc_nonce="$MEMENT0_OSC_NONCE"
    unset MEMENT0_OSC_NONCE
    builtin printf '\e]7770;auth;%s\a' "$__mement0_osc_nonce"
fi

# 2. Ergonomic top-level commands
whatif() { command mement0 whatif "$@"; }
undo()   { command mement0 undo "$@"; }
redo()   { command mement0 redo "$@"; }
recall() { command mement0 recall "$@"; }
m0trace() { command mement0 trace "$@"; }

# 2b. Optional selective auto-undo wrappers (enabled when MEMENT0_AUTO_UNDO=1)
# Uses direct Bash function wrappers so shell variables/globs expand natively in Bash
# (never via `/bin/sh -c`). Use `command rm ...` to bypass tracing anytime.
if [[ "${MEMENT0_AUTO_UNDO:-0}" == "1" ]]; then
    rm()       { command mement0 trace -- rm "$@"; }
    mv()       { command mement0 trace -- mv "$@"; }
    cp()       { command mement0 trace -- cp "$@"; }
    sed()      { command mement0 trace -- sed "$@"; }
    chmod()    { command mement0 trace -- chmod "$@"; }
    truncate() { command mement0 trace -- truncate "$@"; }
fi

# 3. OSC 133 + private OSC 7770 semantic boundary hooks
__mement0_b64() {
    builtin printf '%s' "$1" | command base64 -w0 2>/dev/null || builtin printf '%s' "$1" | command base64 | command tr -d '\n'
}

__mement0_in_cmd=0
__mement0_in_prompt=1

__mement0_preexec_trap() {
    if [[ "${__mement0_in_prompt:-1}" -eq 1 ]]; then
        return
    fi
    case "${BASH_COMMAND:-}" in
        __mement0_prompt_pre|__mement0_prompt_pre\ *|__mement0_prompt_post|__mement0_prompt_post\ *)
            return
            ;;
    esac
    if [[ "${__mement0_in_cmd:-0}" -eq 0 ]]; then
        __mement0_in_cmd=1
        if [[ -n "${MEMENT0_SESSION_ID:-}" ]]; then
            local cwd_b64 cmd_b64
            cwd_b64="$(__mement0_b64 "$PWD")"
            cmd_b64="$(__mement0_b64 "$BASH_COMMAND")"
            if [[ -n "${__mement0_osc_nonce:-}" ]]; then
                builtin printf '\e]7770;start;%s;%s;%s\a' "$__mement0_osc_nonce" "$cwd_b64" "$cmd_b64"
            else
                builtin printf '\e]7770;start;%s;%s\a' "$cwd_b64" "$cmd_b64"
            fi
        fi
        builtin printf '\e]133;C\a'
    fi
}

__mement0_prompt_pre() {
    local exit_code=$?
    __mement0_in_prompt=1
    if [[ "${__mement0_in_cmd:-0}" -eq 1 ]]; then
        builtin printf '\e]133;D;%d\a' "$exit_code"
        __mement0_in_cmd=0
    fi
    return "$exit_code"
}

__mement0_prompt_post() {
    local exit_code=$?
    builtin printf '\e]133;A\a'
    __mement0_in_prompt=0
    return "$exit_code"
}

trap '__mement0_preexec_trap' DEBUG

if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a "* ]]; then
    __mement0_has_pre=0
    __mement0_has_post=0
    for __mement0_pc in "${PROMPT_COMMAND[@]}"; do
        [[ "$__mement0_pc" == "__mement0_prompt_pre" ]] && __mement0_has_pre=1
        [[ "$__mement0_pc" == "__mement0_prompt_post" ]] && __mement0_has_post=1
    done
    if [[ "$__mement0_has_pre" -eq 0 ]]; then
        PROMPT_COMMAND=("__mement0_prompt_pre" "${PROMPT_COMMAND[@]}")
    fi
    if [[ "$__mement0_has_post" -eq 0 ]]; then
        PROMPT_COMMAND+=("__mement0_prompt_post")
    fi
    unset __mement0_has_pre __mement0_has_post __mement0_pc
else
    __mement0_pc="${PROMPT_COMMAND:-}"
    __mement0_pc="${__mement0_pc#;}"
    __mement0_pc="${__mement0_pc%;}"
    if [[ ";${__mement0_pc};" != *";__mement0_prompt_pre;"* ]]; then
        __mement0_pc="__mement0_prompt_pre${__mement0_pc:+;$__mement0_pc}"
    fi
    if [[ ";${__mement0_pc};" != *";__mement0_prompt_post;"* ]]; then
        __mement0_pc="${__mement0_pc:+$__mement0_pc;}__mement0_prompt_post"
    fi
    PROMPT_COMMAND="$__mement0_pc"
    unset __mement0_pc
fi
