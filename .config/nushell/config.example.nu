# Nushell configuration for working on Traceroute Map, which `devbox shell` opens.
#
# Copy this to .config/nushell/config.nu to customise it.
# Git ignores that path and it takes precedence, so your own version never shows up as a change.
#
# Deliberately absent: wrappers around build, test and lint.
# Those live in devbox.json as `devbox run <script>`, which always runs in sh, so no script depends on Nushell.

# ---------------------------------------------------------------------------------------------
# Shell behaviour
# ---------------------------------------------------------------------------------------------

# Assign individual keys instead of replacing $env.config entirely, so the defaults are kept.
$env.config.show_banner = false

# The SQLite history records the working directory, exit code and duration of each command.
$env.config.history.file_format = "sqlite"
$env.config.history.max_size = 1_000_000
$env.config.history.sync_on_enter = true
$env.config.history.isolation = false
# A leading space keeps a command out of the history, for anything containing a secret.
$env.config.history.ignore_space_prefixed = true

$env.config.completions.algorithm = "fuzzy"
$env.config.completions.sort = "smart"
$env.config.completions.case_sensitive = false

# Colours external commands that are on PATH, so you can see at a glance whether a toolchain is active.
$env.config.highlight_resolved_externals = true

# Let the terminal track the working directory and mark the boundaries between commands.
$env.config.shell_integration.osc2 = true
$env.config.shell_integration.osc7 = true
$env.config.shell_integration.osc133 = true

$env.config.rm.always_trash = false

$env.config.cursor_shape.emacs = "line"
$env.config.cursor_shape.vi_insert = "line"
$env.config.cursor_shape.vi_normal = "block"

# Ctrl-o opens the current line in an editor.
$env.config.buffer_editor = ($env.EDITOR? | default "vim")

# ---------------------------------------------------------------------------------------------
# Completions for external commands
# ---------------------------------------------------------------------------------------------

# Nushell completes its own commands itself.
# For other programs, such as git, it calls the `completer` function below.
# That function gets the words typed so far, such as [git commit -m ""], and returns the suggestions.
# Nushell already replaces an alias such as `gc` with `git commit` before calling the function.
$env.CARAPACE_BRIDGES = "zsh,fish,bash,inshellisense"

$env.config.completions.external = {
  enable: true
  max_results: 100
  completer: {|spans|
    # After `git commit -m`: the types from .githooks/commit-types.txt, with their meaning in the menu.
    if ($spans | first 2) == [git commit] and ($spans | last 2 | first) in [-m --message] {
      let typed = $spans | last | str trim --left --char '"'
      return (
        open --raw ($env.WORKSPACE | path join ".githooks/commit-types.txt")
          | lines
          | where $it !~ '^#'
          | parse "{type}\t{description}"
          # Nushell does not filter by itself, so keep only the types that start with what was typed.
          | where type starts-with $typed
          # `display_override` is what the menu shows; `value` is what Tab inserts, with a leading quote.
          | each {|t| { display_override: $"($t.type):", value: $"\"($t.type): ", description: $t.description } }
      )
    }

    # Otherwise: carapace, which knows git, uv and hundreds of other programs.
    # Without carapace, or if it has no answer, Nushell falls back to file names.
    if (which carapace | is-empty) { return null }
    carapace $spans.0 nushell ...$spans
      | from json
      | if ($in | default [] | where value =~ '^-.*ERR$' | is-empty) { $in } else { null }
  }
}

# ---------------------------------------------------------------------------------------------
# Git shorthand
# ---------------------------------------------------------------------------------------------

alias gst = git status --short --branch
alias gl = git log --oneline --graph --decorate -20
alias ga = git add
alias gc = git commit
alias gp = git push
alias gd = git diff
alias gds = git diff --staged
alias cd-workspace = cd $env.WORKSPACE

# ---------------------------------------------------------------------------------------------
# SSH keys
# ---------------------------------------------------------------------------------------------

# One ssh-agent per user, at a fixed socket, so a password-protected key is unlocked once for every shell.
def ssh-agent-socket []: nothing -> string {
  $env.XDG_RUNTIME_DIR? | default $nu.temp-dir | path join $"ssh-agent-($env.USER? | default 'me').sock"
}

# Whether an agent answers at the socket: `ssh-add -l` exits 0 with keys, 1 without, and 2 when no agent answers.
def ssh-agent-answers [socket?: string]: nothing -> bool {
  if ($socket | is-empty) or (which ssh-add | is-empty) { return false }
  (with-env { SSH_AUTH_SOCK: $socket } { ^ssh-add -l | complete }).exit_code in [0 1]
}

# Unlock an SSH key, asking for its password once: `add-ssh-key`, or `add-ssh-key ~/.ssh/id_work` for another key.
# It uses the agent that answers, such as one forwarded over SSH, or else starts one that later shells find by themselves.
def --env add-ssh-key [key?: path] {
  if (which ssh-agent | is-empty) {
    error make { msg: "ssh-agent is not installed: install OpenSSH on this machine" }
  }
  if not (ssh-agent-answers $env.SSH_AUTH_SOCK?) {
    let socket = ssh-agent-socket
    if not (ssh-agent-answers $socket) {
      # The socket of an agent that has stopped would make the new one fail.
      rm --force $socket
      ^ssh-agent -a $socket | ignore
    }
    $env.SSH_AUTH_SOCK = $socket
  }
  if $key == null { ^ssh-add } else { ^ssh-add $key }
  ^ssh-add -l
}

# A new shell uses the agent of `add-ssh-key` while it runs, unless another agent answers.
if not (ssh-agent-answers $env.SSH_AUTH_SOCK?) and (ssh-agent-answers (ssh-agent-socket)) {
  $env.SSH_AUTH_SOCK = ssh-agent-socket
}

# ---------------------------------------------------------------------------------------------
# Starship prompt
# ---------------------------------------------------------------------------------------------

$env.STARSHIP_SHELL = "nu"

if (($env.WORKSPACE | path join ".config/starship.toml") | path exists) {
  $env.STARSHIP_CONFIG = ($env.WORKSPACE | path join ".config/starship.toml")
} else {
  $env.STARSHIP_CONFIG = ($env.WORKSPACE | path join ".config/starship.example.toml")
}

def create_left_prompt [] {
  starship prompt --cmd-duration $env.CMD_DURATION_MS --status=$env.LAST_EXIT_CODE
}

$env.PROMPT_COMMAND       = { || create_left_prompt }
$env.PROMPT_COMMAND_RIGHT = ""

$env.PROMPT_INDICATOR           = ""
$env.PROMPT_INDICATOR_VI_INSERT = ": "
$env.PROMPT_INDICATOR_VI_NORMAL = "〉"
$env.PROMPT_MULTILINE_INDICATOR = "::: "
