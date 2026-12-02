# Mement0 shell integration for Fish
# Add to ~/.config/fish/config.fish: mement0 init fish | source

if status is-interactive; and not set -q MEMENT0_NO_PTY
    if not set -q MEMENT0_SESSION_ID; or begin; set -q TMUX_PANE; and test "$MEMENT0_WRAPPED_TMUX_PANE" != "$TMUX_PANE"; end
        if type -q mement0
            exec mement0 session --shell (status fish-path)
        end
    end
end

# Capture per-session OSC authentication nonce into a non-exported variable and scrub from env
if set -q MEMENT0_SESSION_ID; and test -n "$MEMENT0_SESSION_ID"; and set -q MEMENT0_OSC_NONCE; and test -n "$MEMENT0_OSC_NONCE"
    set -gu __mement0_osc_nonce "$MEMENT0_OSC_NONCE"
    set -e MEMENT0_OSC_NONCE
    builtin printf '\e]7770;auth;%s\a' "$__mement0_osc_nonce"
end

function whatif --wraps="mement0 whatif"
    command mement0 whatif $argv
end

function undo --wraps="mement0 undo"
    command mement0 undo $argv
end

function redo --wraps="mement0 redo"
    command mement0 redo $argv
end

function recall --wraps="mement0 recall"
    command mement0 recall $argv
end

function m0trace --wraps="mement0 trace"
    command mement0 trace $argv
end

function __mement0_b64
    set -l out (builtin printf '%s' "$argv[1]" | command base64 -w0 2>/dev/null)
    if test $status -ne 0
        set out (builtin printf '%s' "$argv[1]" | command base64 | command tr -d '\n')
    end
    builtin printf '%s' "$out"
end

function __mement0_preexec --on-event fish_preexec
    if set -q MEMENT0_SESSION_ID; and test -n "$MEMENT0_SESSION_ID"
        set -l cwd_b64 (__mement0_b64 "$PWD")
        set -l cmd_b64 (__mement0_b64 "$argv[1]")
        if set -q __mement0_osc_nonce; and test -n "$__mement0_osc_nonce"
            builtin printf '\e]7770;start;%s;%s;%s\a' "$__mement0_osc_nonce" "$cwd_b64" "$cmd_b64"
        else
            builtin printf '\e]7770;start;%s;%s\a' "$cwd_b64" "$cmd_b64"
        end
    end
    builtin printf '\e]133;C\a'
end

function __mement0_postexec --on-event fish_postexec
    builtin printf '\e]133;D;%d\a' $status
end

function __mement0_prompt --on-event fish_prompt
    builtin printf '\e]133;A\a'
end
