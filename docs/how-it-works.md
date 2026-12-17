# How nimble works

nimble is one Go binary with two jobs. On a **workstation** (macOS or Debian) it keeps a checkout of your config repo at `~/.nimble`, applies it to the workstation itself, and sets up and updates the **hosts** over SSH. On a **host** (Debian) it applies a snapshot of the config that the workstation sends. This document describes what each part does, step by step, with the files and commands involved. For installing and everyday use, see the [README](../README.md).

## Contents

1. [The model](#the-model)
2. [The config repo](#the-config-repo)
3. [Applying the config to a machine](#applying-the-config-to-a-machine)
4. [Tools](#tools)
5. [Pinned languages](#pinned-languages)
6. [Hosts](#hosts)
7. [Hardening](#hardening)
8. [Keys and domains](#keys-and-domains)
9. [Tokens](#tokens)
10. [Services: the Claude Code server](#services-the-claude-code-server)
11. [Checking: status and doctor](#checking-status-and-doctor)
12. [nimble itself](#nimble-itself)
13. [Reference: environment and files](#reference-environment-and-files)

## The model

```
 edit (commands or by hand)        nimble push              nimble update
 workstation: ~/.nimble  ──commit──▶  GitHub (config repo)  ──pull──▶  every workstation
        │
        │ nimble update <host> | all
        ▼
 host: ~/.nimble = snapshot  +  ~/.local/bin/nimble   →  apply, harden, service sync
```

- **Workstation**: the machine with the config checkout. It is a Mac, or a Debian or Ubuntu machine whose host file says `mode: workstation` (`init --new` writes that file). It generates the ssh config for the hosts and is where config changes are committed (a host changes only its own host file, which the workstation reads back; see "Changes made on a host"). A Debian or Ubuntu workstation is hardened like a host, once it has a host file and a key to trust.
- **Managed host**: a Debian or Ubuntu machine in `hosts/` with mode `managed` (the default). nimble sets it up, hardens it and keeps it updated. It never sees the config repo, only a snapshot of what it needs.
- **ssh entry**: a host with `mode: ssh`. It only gets an entry in the workstation's ssh config.
- Commands that change an inventory write the file and commit it locally (`git add --all` of the directories they changed, then `git commit`). `tool use`, `tool update` and `edit` only write files; `nimble push` commits those. `nimble push` commits the hand edits, always pulls, then shows what goes out — the commits and `git diff --stat` against the upstream; with `--diff` also the full diff, in git's pager — and on a terminal asks; declined (or Esc, or nothing pulled), the hand edits' commit is undone and they are uncommitted again. Their commit message is asked for after the yes (or given with `-m`). A push rejected because another machine pushed meanwhile pulls and pushes again. Machines pick changes up with `nimble update`. `nimble changes` shows what the next push publishes without committing or pushing anything (`--diff` adds the full diff, in git's pager), for the config repo and a personal layer with its own git repo.
- **Conflicts.** Every machine pushes to the config repo's `main`; `push` (with the hand edits committed first, so nothing goes through git's stash) and a local `update` (hand edits stay uncommitted: `--autostash`) pull with `git pull --rebase`. Changes to different files, or different lines of one file, merge by themselves. When the same lines were changed here and on another machine, the rebase is aborted — the repo is exactly as before, never half-rebased — and nimble names the files and the commits on both sides. On a terminal it offers to resolve them: the files open in your editor (see "The editor"), and once they have no conflict markers left and the YAML is valid, the rebase goes on with your commits on top; stopped, everything goes back to how it was. Without a terminal it stops with an error. In a local `update`, uncommitted edits that clash with what was pulled (the pull itself goes through): resolved in the editor the same way, they stay uncommitted; otherwise the files are exactly what was pulled and the edits wait in git's stash (`git -C ~/.nimble stash pop`).
- **Unpublished changes.** After every command on a machine with the config checkout, nimble warns on stderr while something isn't published yet ("1 commit not published yet — the other machines don't have it: nimble push"). It leaves out shell completion, help (`help`, `--help`), `changes` (which ends with that warning itself) and the commands that programs run: git's credential helper (git would show the warning at every pull from GitHub), the agent and its children. On a host the warning is about its host file, while it has changes the workstation hasn't read back yet.
- **Prompts.** Lists filter as you type; Esc or Ctrl+C leaves any prompt and ends nimble gracefully (exit status 0), without changing anything further.
- **Invalid command lines.** An unknown command or flag, a flag value of the wrong form or a wrong number of arguments ends nimble with exit status 2 before it reads any configuration, and without the warning about unpublished changes. The error is one line that starts with `invalid arguments:`, says what is wrong and names the help of the command. It never repeats a word or a value of the command line: a token pasted at the wrong place doesn't end up in a log. Another error ends with exit status 1.
- **Output.** `---` starts a step, `==>` reports a change. A step that only waits (a build or download, an install, sending nimble or the snapshot to a host, release lookups) shows a spinner on a terminal: `⠹ send nimble` while it runs, then `✓ send nimble  2.1s` (or `✗` when it fails). Anything that prints meanwhile — nimble's own lines and prompts, a command's output, ssh asking for a key touch, sudo about to ask for a password — stops the spinner first and leaves a plain `--- send nimble` line, so a prompt is never drawn over. Without a terminal (pipes, CI) a waiting step is a plain `---` line; `tool update --markdown` prints none. These lines, the spinner, the prompts, warnings and errors go to stderr; stdout carries only the result of a command (a report such as `status`, `doctor` or `key list`, `path`, `token print`), so a program that reads it gets only that. Colors appear only while stdout and stderr are both terminals and `NO_COLOR` is not set.
- **Shared layer.** The command, output and prompt code is the Go package `github.com/nimblescape/nimble/cli`, which other command-line programs use as well (nimblesec): `cli.Execute` runs the cobra root command and turns its error into the exit status, and shell completion comes from the cobra command definitions.

## The config repo

The repo lives at `$NIMBLE_HOME`, by default `~/.nimble` (`nimble path` prints it). `nimble init` asks whether to create it from a skeleton built into nimble (your first machine) or to clone yours; `--new` and `--repo owner/name` answer that up front, for scripts.

| Path | Holds |
|---|---|
| `nimble.yaml` | `format`, `defaultTemplate`, `domains`, shared `links` |
| `hosts/<name>.yaml` | One machine each, workstations included: its tools and login shell among them |
| `templates/<name>.yaml` | Starting points: tools and a login shell that `host create` copies into a host file |
| `keys/enclave/<machine>-<label>.pub` | A workstation's daily key (Secure Enclave) |
| `keys/pq/<machine>-<label>.pub` | A workstation's `ssh-mldsa87-p384` key (ML-DSA-87 + ECDSA P-384) |
| `keys/mldsa44-ed25519/<machine>-<label>.pub` | A workstation's `ssh-mldsa44-ed25519` key (ML-DSA-44 + Ed25519) |
| `keys/yubikey/<name>.pub` | A YubiKey backup (Ed25519) |
| `keys/yubikey-pq/<name>.pub`, `<name>.yubikey` | The `ssh-mldsa87-p384` key of a YubiKey backup and its record, with the ML-DSA-87 key sealed for the YubiKey |
| `keys/yubikey-mldsa44-ed25519/<name>.pub`, `<name>.yubikey` | The `ssh-mldsa44-ed25519` key of a YubiKey backup and its record, with the ML-DSA-44 + Ed25519 key sealed for the YubiKey |
| `toolchain/pins.yaml` | The pinned languages and the npm, Go and uv tools |
| `shell/` | Shared shell files: `env.sh`, `common.sh`, `zshrc`, `bashrc`, `zsh/*.zsh`, `bash/*.bash`, `starship.toml` |
| `ssh/defaults` | Settings appended to the generated ssh config |
| `personal/` | The personal layer: `nimble.yaml` (links), `shell/`, app settings such as `macos/iterm2/` |
| `macos/touchid-sudo.sh` | Turns on Touch ID for sudo on a Mac (run by hand) |
| `.github/workflows/patch-updates.yml` | The daily pin updates |
| `local.sh`, `cache/`, `backup/` | This machine only, ignored by git (see [Reference](#reference-environment-and-files)) |

All YAML is parsed strictly: an unknown key or a wrong type is an error. Keys are camelCase. `apply` and `push` validate the whole repo first, `toolchain/pins.yaml` included, and stop on any problem; `nimble doctor` lists them.

### nimble.yaml

```yaml
format: 2                   # host files hold their tools and shell (see Templates)
defaultTemplate: dev        # what host create offers to copy; machines without a host file get it
domains:                    # in order; the first is the default
  main:
    label: ssh              # label of the domain's daily key
  lab:
    label: lab
links:                      # files linked into $HOME on every machine
  - from: git/ignore        # relative to the repo
    to: .config/git/ignore  # relative to $HOME
    os: macos               # optional: macos | debian
tokenGrant: 15m             # optional: how long a sealed token opens again without Touch ID (see Tokens)
nimblesecFarm: owner/farm   # optional: the farm repo of the tool nimblesec (see Tools)
```

An **administration domain** decides which keys a host trusts (see [Keys and domains](#keys-and-domains)). There must be at least one, and each needs a label.

### Host files

| Key | Values | Default |
|---|---|---|
| `address` | hostname or IP | required, except for `mode: workstation` |
| `user` | the admin user on the host | `debian` |
| `domain` | a domain from `nimble.yaml` | the first domain |
| `mode` | `managed`, `ssh`, `workstation` | `managed` |
| `tools` | tools from the catalog | none: nothing is installed |
| `shell` | `zsh`, `bash` | none: the login shell stays as it is |
| `services` | list of `{service: claude, repo: owner/name, state: enabled\|disabled}` | none |
| `harden` | `full`, or `sudo` for a host someone else manages | `full` |
| `sudoAllowed` | accounts that keep their sudo rights, e.g. a service account | none |
| `loginKeysAllowed` | SHA-256 fingerprints (`SHA256:…`, as `ssh-keygen -l` prints them) of login keys of the admin that are not nimble's and stay on purpose, e.g. the key another host logs in with | none: harden offers to remove every key outside nimble's block |
| `jump` | the host in `hosts/` this one is reached through (ssh's `ProxyJump`); `address` is then resolved there | none: reached directly |
| `reach` | hosts in `hosts/` (or `all`) this managed host gets ssh entries for, in its own ssh config | none: no ssh config on the host |
| `fqdn` | the host's full name, which its SSH host certificate names; ssh checks the host by the certificate when a CA in `keys/hostca/` vouches for the name (see [SSH host CAs](#ssh-host-cas)) | none: ssh checks the host key it saw first |

```yaml
# hosts/devbox.yaml
address: devbox.example.com
user: debian
tools: [starship, node, go, python, docker]
shell: zsh
services:
  - service: claude
    repo: owner/app
    state: enabled
```

`host create` asks for mode, the host it is reached through (when there are others; `--jump`, empty for directly), address, admin user, domain and the template to copy (`--template`; the default is `defaultTemplate`, `none` copies nothing; a host reached over ssh only gets none), copies that template's tools and shell into the file, checks and writes it, regenerates the ssh config (on a workstation) and offers `nimble init <name>`. A host name has lower-case letters, digits, `.`, `-` and `_`. `host set <name> key=value…` changes `address`, `user`, `domain`, `mode`, `shell`, `tools` (comma list), `jump`, `reach` (comma list) or `fqdn` (an empty value removes the key), validates the whole repo and restores the file if that fails. A changed `jump` is in the workstation's ssh config at once; for a changed entry (address, user, mode, jump) it also names the hosts whose own ssh config has one for it, to update (see [ssh config](#ssh-config)). `template=<name>` isn't a setting: it copies that template's tools and shell over the host's, after saying which of the host's tools that drops (they stay installed; `tool select` uninstalls) and, on a terminal, asking. `host edit` opens the file in your editor (see "The editor" below) and validates it when you close it. `host show <name>` prints the configuration as nimble applies it: the file's settings and the defaults it leaves out (`mode: managed`, `user: debian`, the first domain, `harden: full`; on a workstation no admin user, domain or hardening), each value not from the file marked `# default`; the file's leading comments are kept. `host remove` deletes the file, unless another host's `jump` or `reach` names it; the host itself is not touched. `host list` shows a jump as `user@address via <jump>`.

### Templates

| Key | Values | Default |
|---|---|---|
| `description` | free text, shown by `template list` | none |
| `os` | `macos`, `debian` (Debian and Ubuntu) | both |
| `shell` | `zsh`, `bash` | none: the login shell stays as it is |
| `tools` | names from the tool catalog | none: nothing is installed |

A template is copied, never referenced: `host create` and `host set <host> template=<name>` write its `tools` and `shell` into the host file, which holds them from then on. Changing or removing a template changes no machine; to take a changed template over, copy it in again. A template with `os: macos` can't be copied into a managed (Debian) host.

How a machine's setup is resolved:

1. With a host file: its `tools` and its `shell` — nothing else.
2. Without a host file: the `defaultTemplate`'s tools and shell. If that template has an `os` and it isn't this machine's, apply stops.
3. No shell: the login shell stays as it is.

`template create <name>` (`--from`, `--tools`, `--shell`, `--os`, `--description`, `--edit`), `set`, `edit`, `default <name>` and `remove` manage them. The default template can't be removed. The skeleton ships `base` (no tools) as the default and `dev` (starship, node, go, python).

**From an older config repo.** Before `format: 2` in `nimble.yaml`, a host file named its template (or, without a `template:` line, got the default template), and a template change reached every machine using it. The first command on the workstation copies the templates in, once: a managed host's or workstation's `tools` become its template's followed by its own, its `shell` its own else the template's, the `template:` line goes (on a host reached over ssh only it just goes), `nimble.yaml` gets `format: 2`, and it is all one commit. Hosts get the rewritten file with their next `nimble update <host>`. A `template:` line in a host file afterwards is an error that says how to copy the template in.

### Changing settings: completion and menus

`host set` and `template set` take `<name> key=value…`. Neither needs the keys remembered:

- **Tab completion** offers the names, then the keys not given yet with what each is for (`nimble host set grizzly j<Tab>` → `jump=`), and after `key=` its values: hosts for `jump`, domains, modes, shells, templates, the catalog's tools, `all` and the hosts for `reach`. In a comma list (`tools`, `reach`) it goes on after the last comma, without what is listed already. A free-text key (`address`, `user`, `description`) offers its current value to edit. `host create` (`--mode`, `--domain`, `--jump`, `--reach`, `--template`) and `template create` (`--tools`, `--shell`, `--os`) complete their flags the same way.
- **The menu**: without `key=value`, on a terminal, `set` lists the settings with their current values. Picking one asks for the new value — a list to pick from, a checklist for a comma list, a text field otherwise — and checks the change at once (a change that wouldn't validate is said and not taken). Changed settings are marked; `save` writes them all, as one commit, exactly like the same `key=value`s on the command line; Esc leaves without saving.
- `nimble host` and `nimble template` alone, on a terminal, offer their subcommands as a menu.

### The editor

`host edit`, `template edit` (and `template create --edit`) and `nimble edit` open VS Code when it is installed (`code` on PATH, or inside the app in `/Applications` or `~/Applications` on macOS) and nimble runs on a desktop: macOS, or Linux with a display (`DISPLAY` or `WAYLAND_DISPLAY`), and not in an ssh session. VS Code's own terminal counts too, also over Remote-SSH. A file opens with `code --wait`, so nimble checks it once its tab is closed; the config repo opens as a folder without waiting. Everywhere else they use `$VISUAL`, or `vi` when it is unset. This is only for nimble's `edit` commands: git and the shell keep `$VISUAL` from `shell/common.sh`.

### The personal layer

`personal/` holds one person's own settings inside the config repo: links in `personal/nimble.yaml` (sources relative to `personal/`), shell lines in `personal/shell/common.sh`, `personal/shell/zsh/*.zsh` and `personal/shell/bash/*.bash`, and app settings. nimble writes no git identity itself; link your git config from here (the skeleton's `personal/nimble.yaml` has the example `from: git/config`, `to: .config/git/config`). If `personal/` is a git repo of its own, `nimble update` pulls it and `nimble push` publishes it.

## Applying the config to a machine

`nimble init` first makes sure git is there, since creating or cloning the config repo needs it: on a Mac it runs Homebrew's official installer (brew.sh) in the terminal when Homebrew is missing — it asks for your password and brings Xcode's Command Line Tools, git among them (`/usr/bin/git` is only a stub without them); on Debian it installs `git` and `ca-certificates`. Any later step that needs Homebrew does the same; only without a terminal does it stop and say to install Homebrew. `nimble apply` does the work. `nimble init` runs it once the repo is there; on Debian it hardens this machine first, if it has a host file and a trusted key. A local `nimble update` pulls the repo (and a personal layer with its own git repo), runs apply with `--upgrade`, on Debian hardens and syncs the services under the same condition, and upgrades a released nimble when there is a newer release. On hosts, the workstation runs it. macOS and Debian share one path. In order:

1. **Checks.** Load and validate the config; stop on any problem. Stop on a system other than macOS or Debian (Debian means `/etc/debian_version` exists), and on Debian when run as root.
2. **This machine's host file.** The name comes from `--as` (remembered in `cache/host`), else the remembered name, else the machine name (`scutil --get LocalHostName` on macOS, the hostname elsewhere; lowercased, up to the first dot). Without a host file the default template applies.
3. **Resolve** tools and login shell: the host file's (see [Templates](#templates)).
4. **Debian:** install `git` and `ca-certificates` if missing.
5. **Dotfiles:** write `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.bashrc`, `~/.profile` (see [Shell](#shell)).
6. **Links** from `nimble.yaml` and `personal/nimble.yaml`.
7. **ssh config** for the hosts, on a workstation only.
8. **`~/.gitconfig`:** created with a comment if missing; a note if it repeats a `[user]` section.
9. **Login shell** set to what the host file asks for.
10. **Tools:** on a workstation first the ssh for the hardware keys (see [The ssh client](#the-ssh-client)); then install the resolved tools; with `--upgrade`, then update the ones that stay current (see [Tools](#tools)). `--no-tools` skips this step. A tool that fails to install is reported, the rest still runs, and apply ends with an error.
11. **Last:** on macOS, point iTerm2 at its settings in the repo; with `NIMBLE_SRC` set (and Go installed), rebuild nimble from its source.

Every step is idempotent: it compares, changes only what differs, and says what it changed. Files it replaces go to `~/.nimble/backup/<YYYYMMDD-HHMMSS>/`, keeping their path relative to `$HOME`.

### Shell

**Dotfiles.** nimble owns the five dotfiles in `$HOME`. Each starts with a managed part, then keeps everything below a marker:

```sh
# Managed by nimble — don't edit this part; nimble rewrites it.
#   every machine: ~/.nimble/shell/common.sh  (zsh only: shell/zsh/, bash only: shell/bash/)
#   this machine:  ~/.nimble/local.sh
source "$NIMBLE_HOME/shell/zshrc"
[ -r "$NIMBLE_HOME/cache/aliases.sh" ] && . "$NIMBLE_HOME/cache/aliases.sh"   # nimble alias, <host> alone: ssh <host>

# ── Added by other tools (nimble keeps these as they are) ──
```

- The managed part is rewritten on every apply; lines that installers append below the marker stay. `nimble status` counts them.
- A dotfile that nimble didn't write is moved to the backup folder first; its lines are not carried over.
- The zsh files are written on macOS, when the login shell is zsh, or when zsh is installed. Otherwise a zsh file that nimble wrote and nothing was added to is removed.
- If `~/.bash_profile` exists, apply warns: bash login shells then skip `~/.profile`.

**Load order.**

| Shell | Order |
|---|---|
| zsh | `~/.zshenv` (sets `NIMBLE_HOME`, sources `shell/env.sh`) → `~/.zprofile` (login shells: `env.sh` again, after macOS's `path_helper`) → `~/.zshrc` → `shell/zshrc`: `shell/common.sh`, `personal/shell/common.sh`, `shell/zsh/*.zsh`, `personal/shell/zsh/*.zsh`, the prompt, `local.sh` → the aliases |
| bash | `~/.profile` (login shells: `NIMBLE_HOME`, `env.sh`, then `~/.bashrc`) → `~/.bashrc` → `shell/bashrc`: `env.sh`, stop if not interactive, `common.sh`, `personal/shell/common.sh`, `shell/bash/*.bash`, `personal/shell/bash/*.bash`, the prompt, `local.sh` → the aliases |

- `shell/env.sh` sets PATH (`~/.cargo/bin`, `~/.local/bin`, `~/.local/go/bin` first, Homebrew on macOS (`/opt/homebrew`, or `/usr/local` on Intel), `~/go/bin` last), `NVM_DIR=~/.nvm`, `UV_PYTHON_PREFERENCE=only-managed` and `STARSHIP_CONFIG=$NIMBLE_HOME/shell/starship.toml`.
- The prompt is starship when it is installed; otherwise a plain prompt that shows `user@host` in bold yellow over SSH.
- `local.sh` (not in git) is loaded last of your files: this machine's own additions. `nimble edit local` opens it.
- **Aliases.** nimble writes `~/.nimble/cache/aliases.sh`, and the managed `~/.zshrc` and `~/.bashrc` load it after your files, in interactive shells only:
  - **Directory aliases**, made with `nimble alias`: `nimble alias add 1a1` in a folder, then `1a1` alone runs `cd` there. They are kept in `personal/aliases.yaml` (folders under your home as `~/…`), so `nimble push` takes them to your other workstations; like other hand edits there, push commits them. `add` without a name asks for it (the folder's name is offered), `remove` without one offers a list, `list` shows them (and a folder missing on this machine) with the hosts' aliases. A name that is a command or one of the shell's own is refused; a directory alias wins over an alias of the same name in your shell files (it loads last). On a host they are refused, like other changes to the config repo there.
  - **Hosts:** every host in the generated ssh config gets an alias, `grizzly` alone runs `ssh grizzly` — on the workstation for all hosts, on a host with `reach` for the ones it reaches. A name that already means something — a command, your own alias or function, a directory alias — keeps its meaning. `NIMBLE_NO_SSH_ALIASES=1` (e.g. in `local.sh`) turns them off.
  - **Terminal hosts:** with `nimblesec` and [its farm](#nimblesecs-farm) (`NIMBLESEC_FARM`, or the farm's clone), every host of the farm's nimbleSEC terminal (`nimblesec terminal hosts`, from `terminal.yaml` of the farm) gets an alias for its terminal: `grizzly` alone runs `nimblesec grizzly`. It takes the place of the host's ssh alias, because the terminal is the way into a nimbleSEC host; `ssh grizzly` still works typed in full. A name that already means something keeps its meaning, as above. nimble writes them again after it installs or updates nimblesec and its farm. `NIMBLE_NO_TERMINAL_ALIASES=1` turns them off.
  - **The `nimble` function**: a change `nimble alias` makes works in the shell it was typed in at once. A program can't change the shell that started it, so the function runs nimble with `NIMBLE_NEXT` naming a file for that shell; `alias add` and `remove` leave the lines there (drop removed aliases, load the alias file again), and the function runs them when nimble is done. Without it (before the first apply after an update of nimble, or in a shell started before), nimble says to open a new shell.
- Completions: both shells complete `nimble`, `gh`, `uv`, `uvx`, `rustup`, `cargo`, `docker`, `nvm`, `gcloud` and `firebase` (its top-level commands, from the skeleton's own list); zsh also completes the arguments of gh extensions and, on macOS, Homebrew's and Docker Desktop's completions. bash loads the system's bash-completion first — Debian's package, or Homebrew's `bash-completion@2` on macOS, which also brings the formulae's completions. Generated completions are cached in `~/.nimble/cache/zsh` and `~/.nimble/cache/bash` and made again only when the tool (the real one, not nimble's program for a sealed token) or the completion file changes. zsh drops the optional `+toolchain` argument from rustup's script, which otherwise completes no subcommand at all (`rustup upd<Tab>`); gh's script rebinds `gh` to itself when it first loads, so the gh-extension wrapper takes it back each time.
- These shell files belong to the config repo: the skeleton writes them once, then they are yours.

**Login shell.**

| Asked for | macOS | Debian |
|---|---|---|
| nothing | unchanged | unchanged (back to bash if it was the zsh launcher); `bash-completion` installed where sudo works (otherwise a warning) |
| `zsh` | `/bin/zsh` | `/usr/local/bin/nimble-shell`, the zsh launcher |
| `bash` | Homebrew's bash and `bash-completion@2` (installed if missing) | `/bin/bash`; `bash-completion` installed where sudo works (otherwise a warning) |

The shell is added to `/etc/shells` if needed and set with `chsh`.

**zsh on Debian, fail-safe.** With zsh as the login shell on Debian, nimble installs zsh and three files:

- `/usr/local/bin/nimble-shell`: starts zsh when `zsh -fc true` works, otherwise bash, with `$SHELL` set to match. Logging in never fails, even with zsh broken or removed.
- `/usr/local/bin/nimble-apt-guard` and `/etc/apt/apt.conf.d/50nimble-zsh-guard`: an APT hook (`DPkg::Pre-Install-Pkgs`) that refuses to remove zsh through apt while any user's login shell is the launcher, and names the clean way (`nimble host set <host> shell=bash`, then `nimble update`).

Installers are kept from editing shell files: rustup runs with `--no-modify-path`, uv's installer with `UV_NO_MODIFY_PATH=1`.

### Links

Each link symlinks `$HOME/<to>` to `<layer>/<from>` (absolute paths). Links with an `os` that doesn't match are skipped. A missing source fails validation. A symlink pointing elsewhere is replaced; any other file there is moved to the backup folder first. Removing a link from `nimble.yaml` does not delete the symlink.

### ssh config

On a workstation, apply writes `~/.nimble/cache/ssh_config` and, unless `~/.ssh/config` already includes it, adds `Include ~/.nimble/cache/ssh_config` at its top (the old file is backed up first). The generated file has one entry per host in `hosts/` with an address (workstations excluded), sorted by name, then `ssh/defaults`:

```
Host devbox
  HostName devbox.example.com
  User debian
  IdentityFile ~/.ssh/id_ed25519_enclave_ssh
  ForwardAgent yes
  AddKeysToAgent yes
```

- `IdentityFile` names the domain's daily key: its public key file, with no private key file; ssh finds the key in `nimble agent` (see [Keys and domains](#keys-and-domains)). The post-quantum keys come first, `ssh-mldsa87-p384` and then `ssh-mldsa44-ed25519`, each only where the `ssh` of the workstation knows its type, and the old key of a handover comes after the daily key until the handover ends.
- `ForwardAgent` and `AddKeysToAgent` are set for managed hosts only, so a plain `ssh devbox` forwards the agent that confirms sudo there. `mode: ssh` entries get neither.
- The skeleton's `ssh/defaults` adds connection sharing (`ControlMaster auto`, `ControlPersist 5m`), `IdentitiesOnly yes` and, on a Mac, the default daily key for hosts outside `hosts/`. A config repo made before the sealed daily key still names the P-256 key there (`~/.ssh/id_ecdsa_sk_rk_ssh` with macOS's provider): change it to `IdentityFile ~/.ssh/id_ed25519_enclave_ssh` once the handover has ended. The file is yours, so nimble doesn't change it.
- The generated file starts with `IgnoreUnknown UseKeychain`: that option is known only to macOS's own ssh, and a line with it in `~/.ssh/config` would otherwise stop the OpenSSH nimble sets up.
- A host with `jump: <host>` gets `ProxyJump <host>`: ssh connects to that host first and on from there to the address, which that host resolves (an address of its own network works). Both hops log in with the workstation's daily key, so the jump host sees no key and the agent is forwarded to the target only. `nimble init` makes its first password login through the jump host too, and `--yubikey` reaches the jump host with the YubiKey as well (it hands ssh a config file with `-F`, which ssh passes on to the jump; `-o` options it doesn't).
- A host with an `fqdn` that a CA in `keys/hostca/` vouches for gets `HostKeyAlias <fqdn>`, `UserKnownHostsFile ~/.nimble/cache/known_hosts` and `StrictHostKeyChecking yes`: ssh checks it by its host certificate alone, which must name the fqdn, and learns no host key on the first login (see [SSH host CAs](#ssh-host-cas)).
- The workstation's ssh config, `ssh/defaults` included, stays on the workstation: no snapshot carries it.

**A host's own ssh config.** `reach` gives a managed host ssh entries for other hosts, so `ssh grizzly` works on swan too:

```sh
nimble host set grizzly jump=swan address=10.0.20.5   # behind swan, in its VLAN
nimble host set swan reach=grizzly                    # then: nimble update swan
```

- The workstation renders the entries into that host's snapshot only (`ssh/config`); apply on the host writes them to `~/.nimble/cache/ssh_config` and includes it at the top of the host's `~/.ssh/config` (the old one backed up). With `reach` removed, apply takes both out again. Without `reach`, the host's ssh config is never touched.
- An entry has `HostName`, `User`, `ProxyJump` (unless the target is reached through this host itself), the lines of a host certificate as on the workstation (the snapshot carries `keys/hostca/`, and apply writes the host's `~/.nimble/cache/known_hosts`) and, for managed targets, `ForwardAgent yes`: no `IdentityFile`, no keys on the host. Logins take the workstation's key from the agent forwarded there, so Touch ID confirms each one on the workstation — and sudo on the target too.
- `reach: all` means every host in `hosts/` but itself and the workstations; a reached host's jump host gets an entry too. `host show` lists what the entries are.
- A change to a reached host (address, user, mode, jump) or to `reach` gets to the host with `nimble update <host>`; `host set` names the hosts. Set on the host itself, `reach` is read back like any change there and rendered with the workstation's next `nimble update <host>`.

### The ssh client

Every workstation gets an ssh that works with the daily key and the YubiKey backups. It is not a tool to choose; apply sets it up on every workstation, and `nimble update` keeps it current.

- **macOS:** macOS's own OpenSSH has no FIDO support, so it can't use a YubiKey. apply installs Homebrew's OpenSSH and links it; Homebrew's `bin` comes first in PATH, so it is the `ssh` of every shell and of nimble. The daily key and the post-quantum keys are in `nimble agent`, which every ssh reaches through `SSH_AUTH_SOCK`. Apps that call `/usr/bin/ssh` directly still reach the hosts with the daily key, through the same generated config and the agent. apply also installs `ykman` (a YubiKey's FIDO PIN, which one is plugged in). `nimble update` runs `brew upgrade` on both.
- **Debian:** Debian's `openssh-client` talks to FIDO keys itself; apply installs it, `yubikey-manager` (ykman), the tools of libfido2 (`fido2-tools`) and `pcscd` from apt. nimble talks to the PIV part of a YubiKey through pcscd, in Go.
- `nimble doctor` reports which ssh is in PATH and whether it can use YubiKeys.

### iTerm2

On macOS, if `personal/macos/iterm2/com.googlecode.iterm2.plist` exists, apply sets iTerm2's `PrefsCustomFolder` to that folder and `LoadPrefsFromCustomFolder` to true, so iTerm2 loads its settings from the repo from its next start.

Saving changes back into that folder is iTerm2's own choice: Settings → General → Settings → **Save changes**. At its default, Manually, changes stay in iTerm2 until you press Save Now — and iTerm2's next start loads the folder's older version over them. Set it to **Automatically** once on each Mac; iTerm2 keeps this choice to itself (it isn't in its preferences or the folder's plist), so nimble can't set it, and says so when it points iTerm2 at the folder. Changes then land in the repo like those of any linked file: `nimble push` shares them.

## Tools

The tool catalog is built into nimble; `nimble tool list` shows it with ✓ (wanted and installed), ✗ (wanted, missing) and • (installed, not wanted), then the pinned versions and their updates.

| Tool | macOS | Debian | `nimble update` keeps it current with |
|---|---|---|---|
| `starship` | Homebrew | newest release binary in `~/.local/bin` | `brew upgrade` / a newer release |
| `node` | the pinned Node through nvm (nvm is installed with it when missing), the newest npm and `@nimblescape/typescript` (the `ts` command), and the TypeScript `ts install --global` picks; installed means the pinned Node is there | the same | nvm, npm and `ts` move to their newest release, TypeScript to the one `ts` picks; Node only moves with its pin |
| `go` | the pinned Go in `~/sdk`, the Go tools | the same | — |
| `python` | uv, the pinned Python, the uv tools | the same | `uv self update` |
| `rust` | rustup and the pinned toolchain | the same | — |
| `gh` | Homebrew | GitHub's apt repository | `brew upgrade` / `apt-get install --only-upgrade` |
| `azure` | Homebrew cask `azure-cli` | Microsoft's apt repository | the same |
| `gcloud` | Homebrew cask `gcloud-cli` | Google's apt repository (`google-cloud-cli`) | the same |
| `docker` | Docker Desktop (cask) | Docker Engine, buildx and compose from Docker's apt repository | Docker Desktop updates itself / apt |
| `firebase` | `firebase-tools` via npm (needs `node`) | the same | npm, when a newer version exists |
| `claude` | Claude Code's official installer (`~/.local/bin/claude`) | the same | its own auto-update |
| `lima` | Homebrew | Lima's release in `~/.local`, QEMU from apt | `brew upgrade` / a newer release |
| `task` | Homebrew (`go-task`) | Task's release binary in `~/.local/bin` | `brew upgrade` / a newer release |
| `nimblesec` | built from the private repo `nimblescape/nimblesec` (a shallow clone in `~/.nimble/cache/src/nimblesec`, `go -C devops build` as its taskfile does, the pinned Go) into `~/.local/bin/nimblesec`; needs `go` and read access (gh's login, else git's credentials). After each build, nimble writes the zsh and bash completion of nimblesec (see [nimblesec's completion](#nimblesecs-completion)). With `nimblesecFarm` in `nimble.yaml`, also a shallow clone of that farm repo in `~/.nimble/cache/src/<name>`, which the dotfiles name in `NIMBLESEC_FARM` (see [nimblesec's farm](#nimblesecs-farm)) | the same | built again when `main` has a new commit; the farm's clone takes the newest commit of its `main` |
| `iterm2` | Homebrew cask (skipped if iTerm.app exists) | skipped (macOS only) | its own updater |

- On a Mac the tools come from Homebrew; without it, nimble runs Homebrew's installer first (see [Applying the config to a machine](#applying-the-config-to-a-machine)).
- <a id="nimblesecs-farm"></a>**nimblesec's farm.** Every command of `nimblesec` except `farm create` reads a farm configuration from `--farm DIR` or `NIMBLESEC_FARM`. `nimblesecFarm: owner/name` in `nimble.yaml` names its GitHub repo. Where `nimblesec` is installed, nimble then keeps a shallow clone of it in a folder with the repo's name, `~/.nimble/cache/src/<name>`: cloned on apply when missing, moved to the newest commit of `main` on `nimble update`, cloned anew when `nimblesecFarm` names another repo, and removed when it names none. The clone of an earlier farm is removed too. The name may not be `nimblesec`, the folder of the clone that `nimblesec` is built from. The managed dotfiles set `NIMBLESEC_FARM` to the clone, unless it is set already (for example in `local.sh` or by a task of nimbleSEC). `NIMBLESEC_FARM` is the one name that every tool uses for the farm, whatever its folder. The clone is a copy to read: change the farm in a checkout of your own and name that checkout in `NIMBLESEC_FARM`. A clone with changes of its own is never updated or removed; nimble warns instead. Without access to the farm repo, nimble warns, and `nimblesec` still runs with `--farm`.
- <a id="nimblesecs-completion"></a>**nimblesec's completion.** After each build of `nimblesec`, and on apply or update when a file is missing, nimble writes the output of `nimblesec completion zsh` to `~/.nimble/cache/zsh/_nimblesec` and the output of `nimblesec completion bash` to `${XDG_DATA_HOME:-~/.local/share}/bash-completion/completions/nimblesec`. zsh reads the first file because `shell/zsh/50-completion.zsh` puts `~/.nimble/cache/zsh` on `fpath`, and bash-completion loads the second file the first time `nimblesec` is completed, so the config repo needs no new line. The scripts only call `nimblesec __complete`, so a Tab offers the machines and hosts of the current farm. When `nimblesec` has no command `completion`, nimble warns and removes the two files.
- What YubiKeys need is not a tool: every workstation gets it (see [The ssh client](#the-ssh-client)).
- **ts and TypeScript come with `node`.** After the pinned Node, nimble installs the newest `@nimblescape/typescript` and runs `ts install --global` without a terminal, so ts doesn't ask: it installs the TypeScript of the current VS Code (looked up online; offline its built-in fallback). `nimble update` repeats both, so TypeScript follows VS Code. Like the other tools, each moves only when there is something newer, and says so then: npm and `ts` after `npm view` names a newer release, TypeScript after `ts install --global --dry-run` (ts 0.3.6 or later) answers `install` (`TypeScript → <version> (was: <version>)`). While TypeScript stays, nothing runs and nothing shows. A `ts` that doesn't know `--dry-run` (exit 2) or gives no clear answer runs `ts install --global` as before.
- **Install** runs on every apply and installs what is missing. Tools install in catalog order; `firebase` pulls in `node`. One tool failing is reported and the others still install; the updates and the later steps still run, and apply ends with an error. On a host, hardening and the services run regardless.
- **Update** runs with `apply --upgrade`, i.e. on `nimble update`. Tools that aren't installed are skipped; a failure is a warning.
- **Vendor apt repositories** get their key in `/etc/apt/keyrings/<name>.gpg` and a list in `/etc/apt/sources.list.d/<name>.list`. For repositories per release, nimble uses this release's codename, or the newest older release of the same distribution the vendor serves (Debian: trixie, bookworm; Ubuntu: resolute, noble …; a release newer than nimble knows tries them all). Docker's repository is per distribution too (`linux/debian`, `linux/ubuntu`). If `apt-get update` fails after adding a list, the list is removed again.
- **`tool select [--host h]`** picks a machine's tools on a terminal: the catalog for its system (`iterm2`, macOS only, is offered only for a Mac; `--host` means a Debian host), with the host file's tools checked. Newly checked tools are installed and added to the host file's `tools`. Unchecked tools of the host file are taken out of it and uninstalled where nimble installed them — through Homebrew, apt or npm, or as its own release binaries (`gh`, `azure`, `gcloud`, `docker`, `firebase`, `iterm2`, `lima`, `task`), and `nimblesec` with its two clones; the language toolchains, starship and Claude Code stay installed and nimble only stops managing them. Before anything is removed nimble warns, tool by tool, what gets uninstalled and what it only stops managing, and asks (default no). Everything is one host-file change and one commit; with `--host` the host's own changes are read back first, the change is recorded on the workstation, the host is updated right away (the full `nimble update <host>`) and the removed tools are uninstalled there. On a host itself, it changes the host's own file (see "Changes made on a host"). Without a terminal, `nimble host set <host> tools=a,b,c` changes the list.
- **`tool shell [zsh|bash|default] [--host h]`** sets a machine's login shell: named, or picked from a list with the host file's setting marked `(current)`. `default` takes `shell` out of the host file: the system's login shell (on Debian, back to `/bin/bash` if nimble had set zsh). It is one host-file change and one commit; on this machine the configs and the login shell are applied right away (`apply` without tools: the zsh dotfiles follow the shell), with `--host` the host's own changes are read back first and the host is updated (the full `nimble update <host>`). On a host itself, it changes the host's own file (see "Changes made on a host"). `nimble host set <host> shell=bash` does the same without applying.

## Pinned languages

Only the programming languages have pinned versions, the same on every machine. The tools stay current, except the Go and uv tools listed in `pins.yaml`, which are installed once.

### pins.yaml

```yaml
node: 26.8.1
go: 1.27.2
rust: 1.100.0
python: 3.12.15          # the default python / python3, and uv's global pin
goTools:                 # go install targets; @latest unless a version is given
  - golang.org/x/tools/gopls
uvTools: []              # uv tool install specs
```

### How each is installed

| Language | Where | How it becomes the default |
|---|---|---|
| Node | nvm in `~/.nvm` (moved to its newest release by `nimble update`); `nvm install <version>` | `nvm alias default <version>` |
| npm, ts, TypeScript | `npm install -g` into the pinned Node: the newest `npm` and `@nimblescape/typescript`; then `ts install --global` installs TypeScript | installed when missing; `nimble update` moves them to their newest release (TypeScript: when `ts install --global --dry-run` says it moves) |
| Go | go.dev's release unpacked into `~/sdk/go<version>`, with the `.unpacked-success` marker (the layout of golang.org/dl and VS Code's Go extension) | `~/.local/go` is a symlink to it, first in PATH. nimble sets no `GOTOOLCHAIN` |
| Go tools | `go install <target>@latest` into `$GOBIN`, else `$GOPATH/bin` | installed once if missing, not upgraded |
| Rust | rustup (`rustup-init --profile default`) in `~/.cargo` | `rustup default <version>` |
| Python | uv (its installer, into `~/.local/bin`); `uv python install <version>` | `uv python install --default` puts `python3` in `~/.local/bin`; `uv python pin --global` |
| uv tools | `uv tool install <spec>` | installed once if missing, not upgraded |

Older versions are never removed (`~/sdk`, nvm, rustup and uv keep them), so switching back is quick and VS Code can still offer them.

### nimble tool use

`nimble tool use [language] [version]` pins a version. Without arguments it shows a list of the pinned languages (`node`, `go`, `rust`, `python`), then the language's releases, newest first, with the current one and the bugfix and feature updates marked, and for Node each release of an LTS line (`LTS Krypton`). Type to filter. With a version, it takes the newest release that matches exactly or by prefix (`nimble tool use go 1.28` takes the newest 1.28.x).

The release lists come from nodejs.org, go.dev (stable releases), GitHub (`rust-lang/rust`) and python-build-standalone's newest release (what uv installs). Only plain `x.y.z` releases count.

`tool use` edits `toolchain/pins.yaml` in place, keeping comments and layout. It doesn't commit or install: `nimble update` installs, `nimble push` commits and shares, `nimble update all` rolls it out.

### Updates: nimble tool list and tool update

A **bugfix update** is the newest release that keeps compatibility, by each language's own scheme; a **feature update** is anything newer than that.

| Pin | Bugfix updates | Feature updates |
|---|---|---|
| Node, Go, Python | the newest patch release of the same `x.y` | a newer minor or major |
| Rust | the newest `1.x` release (Rust ships its fixes there under its stability promise) | a new major |

- `nimble tool list` shows, after the catalog, each pin with its bugfix and feature updates (the release lists are looked up in parallel; a lookup that fails shows as "could not check"), and writes nothing.
- `nimble tool update` on a terminal shows a checklist: bugfix updates checked, feature updates unchecked. Without a terminal it writes every bugfix update.
- `nimble tool update <name>…` writes the bugfix update of the named pins; with `--feature`, their feature update.
- `--markdown` prints the result as a Markdown table (the daily workflow's pull request body). It carries the marker `<!-- feature-updates -->` when there are feature updates and `<!-- incomplete -->` when a lookup failed.
- Like `tool use`, `tool update` edits `pins.yaml` and doesn't commit.

### The daily workflow

The config repo's `.github/workflows/patch-updates.yml` runs every day at 05:17 UTC (and on demand):

1. Get nimble: its installer; while the nimble repo is private, a release or a build of its source through a `NIMBLE_TOKEN` secret (otherwise the run is skipped with a notice).
2. `nimble tool update --markdown`: every bugfix update is written.
3. If `pins.yaml` changed: commit to the branch `patch-updates` and open or update the pull request "Bugfix updates for pinned versions". If Actions may not open pull requests, an issue with a link to open it instead.
4. If there are feature updates: open or update the issue "Feature updates for pinned versions"; close it when there are none (it is left alone when a lookup failed).

After merging: `nimble update` on the workstation, then `nimble update all`.

## Hosts

### Setting up a host: nimble init <host>

The host must be in `hosts/` and managed. The steps:

1. **Key login.** Try `ssh <host> true` with key authentication only, as the admin user (through the generated ssh config).
2. **Bootstrap**, only if key login fails:
   1. Ask which user to log in as first (default `root`) and open one password session to the address, shared for the following steps.
   2. Detect the CPU (`uname -m`) and get a Linux build of nimble for it.
   3. Upload nimble and the domain's trusted public keys to `/tmp`, and run `nimble bootstrap` there as root (directly, or with sudo). It installs sudo, creates the admin user if missing, asks for a password if it has none (it stays the sudo fallback), adds the user to group `sudo`, writes the keys into the user's `authorized_keys` and puts nimble in `~/.local/bin`. The uploads are deleted.
3. **Confirm key login** as the admin user in a fresh connection. If it fails, nimble stops here with nothing locked down.
4. **Send nimble** to `~/.local/bin/nimble` and **send the snapshot** of the host's config (for a host set up before, after reading back what was changed there).
5. **Harden, then apply**, in one connection with the agent forwarded: `sudo nimble harden --user <admin> --as <host> && nimble apply --as <host>`. sudo asks for the admin's password this one time; from then on, the hardware key confirms it. apply runs only if harden's audit passes.
6. **Check sudo** with the hardware key: `sudo -k; sudo -v`.

`nimble host create` offers to run this right away.

### Updating hosts: nimble update <host>… | all

`all` means every host with mode `managed`; a host named on the command line must be managed too (ssh entries and workstations are refused before anything is sent). The workstation must have the checkout on branch `main`. For each host:

1. Read back what was changed on the host since its last snapshot and merge it into the config repo (see "Changes made on a host"), then send the new snapshot. When that merge can't be completed, the host gets nothing and keeps its change.
2. Send nimble.
3. Run, with the agent forwarded: `sudo nimble harden --as <host>`, `nimble apply --upgrade --as <host>`, `sudo nimble service sync --as <host>`. Each runs whatever the one before did, so a tool that fails to install doesn't keep the keys from being synced; the update fails if any of them failed.

nimble for the host is built from `$NIMBLE_SRC` when that is set (a checkout of nimble's source; `CGO_ENABLED=0 GOOS=linux GOARCH=<arch> go build`). Otherwise it is the release asset `nimble_<version>_linux_<arch>.tar.gz` of the running version, downloaded with `gh` (or over HTTPS) and checked against the release's `checksums.txt`. A development build without `NIMBLE_SRC` refuses.

### Snapshots

A host gets only what it needs, never the repo:

- `hosts/<host>.yaml` (with its tools and shell: no template), `toolchain/pins.yaml`, `shell/`, `personal/shell/` if present
- the public keys its domain trusts
- the sealed tokens of `tokens/` (see [Tokens](#tokens)); a token in clear text there is left out, with a warning
- the sources of the links that apply to Debian
- a reduced `nimble.yaml` (no default template, only its own domain, the shared links) and, if there are personal links for Debian, `personal/nimble.yaml`
- `.sent/hosts/<host>.yaml`: the host file once more, as sent — the base for merging the host's own changes back
- `ssh/config`, with `reach`: the host's own ssh entries, rendered on the workstation (the other host files stay there)
- `.snapshot`: `host`, `commit` (the short commit, plus "+ uncommitted changes" when the checkout had any) and `date` — nothing about the workstation

The snapshot is built from the files on disk, so uncommitted edits in the checkout are included. It is sent as a tar stream over SSH. On the host it is unpacked next to `~/.nimble` first; only a complete snapshot then replaces the old one (everything except `cache/`, `backup/` and `local.sh`), so a transfer that breaks off changes nothing.

On a host, nimble knows from `.snapshot` that it has no repo. Commands that change anything beyond its own host file — other hosts, templates, domains, keys, the pins (`tool use`, `tool update`) — refuse there before they write anything and point to the workstation (`--host <name>` there, then `nimble update <name>`); `nimble edit local` stays, for the host's own `local.sh`. A local `nimble update` on the host re-applies the snapshot it has.

### Changes made on a host

On a host, `tool select`, `tool shell`, `service add|enable|disable|remove` and `host set|edit <host>` change its own host file, and they work there as on the workstation: tools are installed or uninstalled and the login shell is changed right away, a service is installed (asking for its logins) and started. Instead of a commit, each change adds its message to `~/.nimble/.changed`. Editing the host file by hand counts too. `nimble changes` on the host lists them (`--diff`: the diff against the file as sent), `nimble status` marks the host file as changed, and every command warns until the workstation has read them back. The host never gets git or GitHub credentials.

The workstation reads them back over the existing SSH connection before the host gets its next snapshot — on every `nimble update <host>` and `nimble init <host>`, and before `tool select --host`, `tool shell --host` and `service … --host` change that host:

1. Fetch the host file as sent (`.sent/hosts/<host>.yaml`), as it is now, and `.changed`. Without a sent copy (a host not set up yet) or with nothing changed, nothing happens.
2. Merge three ways, with the file as sent as the base: changes made only on the host are taken over, changes to different lines on both sides merge by themselves (`git merge-file`).
3. When the same lines were changed here and on the host, or the merged file isn't valid, the file opens in the editor with conflict markers (`here`, `changed on <host>`), as for a pull; stopped, or without a terminal, the file here stays as it was and the host gets no new snapshot, so its change waits for the next try.
4. Commit only that host file: `hosts: swan service add claude owner/app (on swan)` for one change, `hosts: swan changed on swan (n changes)` with the list for several, `hosts: swan changed on swan` for a hand edit. `nimble push` publishes it.

The new snapshot then carries the merged file, and starts `.sent` and `.changed` afresh.

## Hardening

`sudo nimble harden` runs on every `init` and `update`. It needs root, Debian, the host in `hosts/`, an admin user in group `sudo` with a password, and at least one trusted key for the host's domain.

### Full hardening (default)

In order:

1. **authorized_keys.** The admin user's `~/.ssh/authorized_keys` (0600, in a 0700 `~/.ssh`; root never writes through a symlink there) gets a managed block between `# >>> nimble keys (managed by nimble harden) >>>` and `# <<< nimble keys <<<` with the domain's trusted keys and post-quantum keys, but only those of the highest standard that sshd on the host accepts: the `ssh-mldsa87-p384` keys (ML-DSA-87 + ECDSA P-384) where its OpenSSH has the type, else the `ssh-mldsa44-ed25519` keys (ML-DSA-44 + Ed25519) where it has that type, else the Ed25519 keys (`ssh-ed25519`, `sk-ssh-ed25519@openssh.com`). Keys of any other type are left out, also the old P-256 daily key of a Mac. The rule: an authorized key is always and only of the highest standard that the host accepts. If no key of that standard is there, harden stops and changes nothing. Where sshd takes only `ssh-mldsa87-p384`, the backup is the `ssh-mldsa87-p384` key of a YubiKey (`keys/yubikey-pq/`). Where it takes only `ssh-mldsa44-ed25519`, the backup is the `ssh-mldsa44-ed25519` key of a YubiKey (`keys/yubikey-mldsa44-ed25519/`). If no YubiKey has one, harden warns and the audit reports that only the Macs log in, each with an ssh that knows the type. Added keys appear, removed keys disappear.

   **Keys that nimble doesn't manage.** sshd also takes the lines outside the block, and `~/.ssh/authorized_keys2`. These lines are keys added by hand or by `ssh-copy-id`, such as a key that a renewal has replaced since. harden lists each of them: its type, its SHA-256 fingerprint as `ssh-keygen -l` prints it, its comment and its file, with no key data. On a terminal, harden then asks to remove them (default no: a key that the user still needs, from a machine that nimble doesn't know, must not go without a word). The original of each changed file goes to `/var/backups/nimble/` first, with the time in the name (`home_debian_.ssh_authorized_keys.20261217-013000`), so an earlier backup is never overwritten. Then `authorized_keys` keeps only its comments and nimble's block, and `authorized_keys2` goes. A declined key stays and the audit keeps reporting it. A key that stays on purpose, such as the key that another host logs in with, goes into the host file as `loginKeysAllowed`, by its fingerprint: harden leaves it without a question and the audit accepts it. harden never removes a key when the file has no block of nimble's keys. Duplicates of the managed keys outside the block are removed without a question, as before.
2. **nimble-sudo-confirm**, the program that confirms sudo through the forwarded SSH agent (see [sudo with the hardware key](#sudo-with-the-hardware-key)). It is a small program of its own, apart from nimble, so that only the code of the sudo check runs as root (about 3.6 MB on amd64, against about 9.9 MB for nimble). It links only the package `pkg/sudoconfirm` and the package `seal/sshkey`, which reads the SSH wire format and verifies the two composite key types, and no code of the sealing or the hardware keys. Every nimble release for Linux ships it next to nimble: in the release archive, in the Debian package, through `install.sh`, `nimble upgrade`, a rebuild from `NIMBLE_SRC`, and `nimble update`, which sends it to a host with nimble. harden copies the program next to the running nimble to `/usr/local/lib/nimble/nimble-sudo-confirm` (root-owned, 0755, in a root-owned folder), as a new file renamed into place, when the copy differs. Without the program next to nimble, harden stops before it changes sudo. The PAM module that starts it, `pam_exec.so`, is part of Linux-PAM on every supported release. Nothing is built, downloaded or installed with apt on the host. A host that nimble set up with pam_rssh before loses its pam_rssh lines, and then `libpam_rssh.so` and `/usr/local/share/pam_rssh.version`.
3. **sudo with the hardware key.**
   - `/etc/security/authorized_keys/<admin>.keys`: the sudo keys, root-owned, so the user can't add their own. These are the trusted keys and post-quantum keys of the highest standard that nimble-sudo-confirm takes. It takes every type of the levels: `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384), else `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519), else `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. So with a Mac's `ssh-mldsa87-p384` key in the domain, sudo takes only `ssh-mldsa87-p384` keys, whatever sshd takes for the login. A YubiKey backup confirms sudo with its `ssh-mldsa87-p384` key, which signs only on Linux for now; on a Mac, the password is the fallback.
   - `/etc/pam.d/sudo` and, where the system has it, `/etc/pam.d/sudo-i`: `auth sufficient pam_exec.so quiet quiet_log seteuid type=auth /usr/local/lib/nimble/nimble-sudo-confirm` inserted before `@include common-auth`, so the hardware key comes first and the password is the fallback. Debian and Ubuntu authenticate `sudo -i` with `sudo-i` (sudo's `pam_login_service`), so without the line there, `sudo -i` always asks for the password. The original of each file is kept as `FILE.before-nimble`.
   - `/etc/sudoers.d/10-nimble`: `Defaults env_keep += "SSH_AUTH_SOCK"`, validated with `visudo` before it is put in place. nimble-sudo-confirm doesn't need it (it reads the agent socket from sudo's own environment), but the commands that run under sudo, such as nimble, use the forwarded agent.
4. **Only the admin may sudo.** Other members of group `sudo` are removed, except those in `sudoAllowed`.
5. **NOPASSWD rules.** Active `NOPASSWD` rules in `/etc/sudoers` and `/etc/sudoers.d/*` skip authentication, so sudo would never ask for the hardware key. On a terminal, harden offers to comment each one out (`# disabled by nimble harden (skipped authentication): …`). The original file is backed up to `/var/backups/nimble/`, the change is written atomically and validated with `visudo -c`, and restored if validation fails. Rules whose user is a `sudoAllowed` account are left alone. A declined rule stays and the audit keeps reporting it.
6. **Root password** locked (`passwd -l root`).
7. **sshd.** `/etc/ssh/sshd_config.d/10-nimble.conf` with `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no` and three exact lists, each with only the names that the host's OpenSSH has (`ssh -Q`). Nothing else comes in: a new algorithm of a new OpenSSH needs a change of nimble, and the central security watch names it (see "What is watched, and where" under "Supported releases").
   - `KexAlgorithms`: `mlkem768x25519-sha256` (ML-KEM-768 + X25519, OpenSSH 10.0 and later), `sntrup761x25519-sha512` (sntrup761 + X25519, OpenSSH 9.9 and later) and `sntrup761x25519-sha512@openssh.com` (the same, OpenSSH 8.5 and later), in this order. Each is a hybrid of a post-quantum KEM and X25519, at the strength stock OpenSSH has: no OpenSSH has ML-KEM-1024 + P-384. A recorded session can't be decrypted later with a quantum computer. A client without one of these can't connect; every OpenSSH from 9.0 has one.
   - `PubkeyAcceptedAlgorithms`: only the highest standard the host's OpenSSH has: `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384) where it has the type, else `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519) and its certificate where it has that type, else `ssh-ed25519`, `sk-ssh-ed25519@openssh.com` (Ed25519 on a FIDO2 key, the YubiKey backups) and their certificates. Today every supported release gets the Ed25519 list. OpenSSH 10.6p2 (Debian testing, the Ubuntu development release) has `ssh-mldsa44-ed25519`, and no OpenSSH release has `ssh-mldsa87-p384` yet.
   - `HostKeyAlgorithms`: the same levels: `ssh-mldsa87-p384` where the host's OpenSSH has the type and sshd has such a host key, else `ssh-mldsa44-ed25519` and its certificate where it has that type and such a host key (`ssh-keygen -A` of OpenSSH 10.6p2 makes `/etc/ssh/ssh_host_mldsa44_ed25519_key`), else `ssh-ed25519` and its certificate. Before it writes the file, nimble checks that sshd has a host key of the list (`ssh-keygen -A` makes the missing ones).
   - No host key and no user key of ECDSA (P-256 and the other NIST curves) or RSA is accepted any more, also not from other accounts of the host. A client that knows only the ECDSA host key of the host asks once to confirm the Ed25519 key (a current OpenSSH has learned it already).
   - The file is checked with `sshd -t` (removed again if sshd rejects it), then ssh is reloaded. The audit (`nimble doctor`, `nimble harden`) reports every name sshd takes outside these lists, and every name of a lower level next to a name of a higher one, such as Ed25519 next to `ssh-mldsa44-ed25519`.
8. **Root's authorized_keys.** With root login off, `/root/.ssh/authorized_keys` is unused, but its keys would work again if root login were allowed; cloud images often put the default user's key there. On a terminal, harden offers to remove it (default yes); the original goes to `/var/backups/nimble/root_.ssh_authorized_keys` first (an earlier backup is never overwritten). The admin's key login is checked before harden runs, so this can't lock anyone out. A declined file stays and the audit keeps reporting it.
9. **Audit.**

### harden: sudo

For a host someone else manages, `harden: sudo` in its host file limits hardening to two parts:

- **The user's own login keys.** nimble keeps its block of `~/.ssh/authorized_keys` up to date, as on other hosts. So a renewed daily key reaches the host before nimble removes the old key. The keys outside the block and in `~/.ssh/authorized_keys2` are listed and removed after a question, as on other hosts (see [Full hardening](#full-hardening-default), step 1), unless the host file allows them (`loginKeysAllowed`).
- **sudo with the hardware key.** nimble-sudo-confirm, the sudo key file, the PAM line and the sudoers snippet.

Then the matching part of the audit runs. sshd, root and other accounts stay as they are.

### sudo with the hardware key

sudo on a host asks the forwarded SSH agent for a signature first, so the person confirms with Touch ID on the Mac, or with a touch of a hardware key, and not with a password. The password stays the fallback. nimble does this with its own program, `nimble-sudo-confirm`, in Go. The PAM module `pam_exec.so` of Linux-PAM starts it as root for every sudo, before the password check (the PAM line is in [Full hardening](#full-hardening-default)). Exit status 0 confirms sudo. Any other status makes sudo go on to the password.

The steps:

1. **The user.** pam_exec gives the PAM user (`PAM_USER`) and the PAM service. The program works only for the services `sudo` and `sudo-i` and for a plain user name.
2. **The sudo keys.** They come from the root-owned file `/etc/security/authorized_keys/<user>.keys`. The file and its folder must be owned by root and not writable by others, and the file must not be a symbolic link. A line with options (such as `from="…"`) or with a type outside the four below makes the whole file invalid.
3. **The agent socket.** The calling sudo process must belong to the user (its real user ID). Its own environment, which `/proc/<pid>/environ` holds, names the agent socket (`SSH_AUTH_SOCK`). sudo is a setuid program, so only root with the capability `CAP_SYS_PTRACE` reads it. Root on a normal host has it; a Docker container needs `--cap-add SYS_PTRACE`, else sudo goes on to the password.
4. **The user's rights.** The program then drops to the user (user ID, group ID, no other groups). So the kernel checks that the user may open the socket. The process at the other end of the socket (`SO_PEERCRED`) must run as the user. So another user's agent is refused, also root's, also when its socket is open to everyone. sshd makes the socket of a forwarded agent as the user.
5. **One signature.** The program asks the agent for its keys and takes the first one that is a sudo key of the user. The agent signs fresh data once: the SSHSIG form of OpenSSH, namespace `sudo@nimblescape.com`, over SHA-512 of 32 random bytes, the host name and the user name. The form keeps the signature apart from an SSH login and from every other namespace (git, files). The signature must verify. A signature of a FIDO2 security key (`sk-ssh-ed25519@openssh.com`) must also have the flag that the user touched the key.

Key types: `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384), `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519), `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. The key file holds only the highest standard that is in the domain (see [Full hardening](#full-hardening-default), point 3).

Limits: the agent has 120 seconds for the person to confirm. A message from the agent is at most 256 KiB, and the list of keys at most 100. The program ends itself after 130 seconds. A panic ends it with status 1, so sudo goes on to the password.

Each run writes one line to syslog, facility `auth`, tag `nimble-sudo-confirm`: the key that confirmed, or why the program did not confirm (`journalctl -t nimble-sudo-confirm`). It writes nothing to the terminal (pam_exec runs it with `quiet quiet_log`).

nimble agent on the Mac names such a signature "confirm sudo" in its Touch ID dialog and its log, by the form of the data. The data holds the host and the user only as a hash, so the dialog names the host from the ssh session that asks.

Before this program, nimble shipped the PAM module pam_rssh (Rust). It had no ML-DSA, so sudo took only Ed25519 keys. A review of pam_rssh 1.2.1 found that it took the agent socket from the caller without a check of the owner. A harden run of this nimble takes the pam_rssh lines out and removes the module.

### The audit

Every harden run ends by checking the effective configuration, whatever wrote it. `sudo nimble harden --check` and `nimble doctor` run it on their own.

| Check | How | Wants |
|---|---|---|
| sshd | `sshd -T` for root, the admin and an ordinary user (Match blocks included) | no root login, no password or keyboard-interactive login, no empty passwords, public keys on, only post-quantum hybrid key exchanges (`mlkem…`, `sntrup761…`). A finding names the file and line that set the value, or "sshd's default" |
| root | `passwd -S root` | locked |
| uid 0 | `/etc/passwd` | no account but root |
| empty passwords | `/etc/shadow` | none |
| root's authorized_keys | `/root/.ssh/authorized_keys` | absent |
| login keys | the admin's `~/.ssh/authorized_keys` and `~/.ssh/authorized_keys2` | no key outside nimble's block, except the keys of `loginKeysAllowed` |
| sudo rights | `sudo -l -U <user>` (read in the C locale) for every login account (uid 1000–59999 with a login shell) | only the admin (and `sudoAllowed`) may sudo, the admin without NOPASSWD |
| PAM | `/etc/pam.d/sudo`, `sudo-i` (where it exists), `common-auth`, `sshd`, `su` | in `sudo` and `sudo-i`, the line of nimble-sudo-confirm before `common-auth` and no active pam_rssh line; in all of them, no `auth sufficient pam_permit.so` |
| sudo confirmation | `/usr/local/lib/nimble/nimble-sudo-confirm` and its folder | owned by root, not writable by others, the same file as the `nimble-sudo-confirm` next to the nimble that runs the audit |
| sudo keys | `/etc/security/authorized_keys/<admin>.keys` | present, owned by root, not writable by others |
| host certificate | only on a host whose `fqdn` a CA in `keys/hostca/` vouches for: the `HostCertificate` files of `sshd -T` | a certificate of the Ed25519 host key, a host certificate, signed by such a CA (its key and an Ed25519 signature that verifies), the `fqdn` among its principals, valid now and for 30 more days. nimble writes no `HostCertificate` itself |

The `sudo` level checks only the admin's sudo rights (no NOPASSWD), the admin's login keys, PAM and the sudo keys. Any finding makes harden fail and the update end with an error; apply and `service sync` still run.

## Keys and domains

| Key | Where | Protected by | Trusted by |
|---|---|---|---|
| Daily key | an Ed25519 key, sealed in the workstation's Secure Enclave with ML-KEM-1024 + P-256 (macOS 26 or later; Debian workstations: planned) | Touch ID for every use, with a finger enrolled when the key was made | the hosts of every domain that uses its label |
| Post-quantum keys of a Mac | `ssh-mldsa87-p384`: ML-DSA-87 in the Secure Enclave, P-384 sealed there with ML-KEM-1024 + P-256. `ssh-mldsa44-ed25519`: ML-DSA-44 + Ed25519, sealed there with ML-KEM-1024 + P-256 | Touch ID for every use, with a finger enrolled when the key was made | the hosts of every domain that uses its label, each key where it is the highest standard that sshd takes |
| YubiKey backup | a YubiKey with a resident Ed25519 key (`sk-ssh-ed25519`) | PIN and touch | every managed host whose sshd has neither `ssh-mldsa87-p384` nor `ssh-mldsa44-ed25519` |
| `ssh-mldsa87-p384` key of a YubiKey backup | P-384 in PIV slot 9a, ML-DSA-87 sealed for the YubiKey with ML-KEM-1024 + P-384 (made on Linux) | PIV PIN, FIDO2 PIN and two touches | every managed host whose sshd has `ssh-mldsa87-p384` |
| `ssh-mldsa44-ed25519` key of a YubiKey backup | ML-DSA-44 + Ed25519, sealed for the YubiKey with ML-KEM-1024 + P-384, the same seal as above (made on Linux) | PIV PIN, FIDO2 PIN and one touch | every managed host whose sshd has `ssh-mldsa44-ed25519` but not `ssh-mldsa87-p384` |

- **`nimble key enclave [domain]`** (macOS 26 or later, with the Xcode Command Line Tools): creates the domain's daily key if this Mac has none, writes `keys/enclave/<machine>-<label>.pub` and commits. The daily key is an Ed25519 key (`ssh-ed25519`). The Secure Enclave has no Ed25519, so the enclave helper seals the key there with ML-KEM-1024 + P-256, two keys of the Secure Enclave, the same seal as for the P-384 half of the post-quantum key. P-256 is only part of this seal: no host relies on a P-256 key of the Secure Enclave alone. The sealed key and the handles of the two Secure Enclave keys are in `~/.ssh/id_ed25519_enclave_<label>.enclave` and work only on this Mac; the public key is `~/.ssh/id_ed25519_enclave_<label>.pub`. There is no private key file: `nimble agent` lists the key and signs with it (see "Signatures with the daily key" in [Set up by nimble](#set-up-by-nimble)). ssh uses the agent's key for the `IdentityFile` with no private key file.
- **Which fingers open a key.** The enclave helper makes every key of the Secure Enclave for the fingers that are enrolled in Touch ID when the key is made (`.biometryCurrentSet`). When a finger is added or removed, the Secure Enclave refuses the key for good, and there is no fallback to the login password. So a person who adds a finger can't use the Mac's keys without being noticed. Then a YubiKey backup reaches the hosts and opens the tokens, until `nimble key enclave renew` and `nimble token key enclave renew` make new keys: register a YubiKey before you rely on this. A key that an older nimble made opens with any enrolled finger, also with one added later. Its key file has no `access` mark, and `nimble key list`, `nimble token key list` and `nimble doctor` name it. The two renew commands replace such keys.
- **The switch from the P-256 key.** The daily key of a Mac was a P-256 key in the Secure Enclave (`sc_auth create-ctk-identity -k p-256-ne -t bio`, handle `~/.ssh/id_ecdsa_sk_rk_<label>`). On such a Mac, `nimble key enclave [domain]` makes the Ed25519 key and hands over to it, as a renewal does: the new key replaces the old one in `keys/enclave/`, and the old key stays on the Mac, offered after the new one, until every host has the new key. Then nimble deletes it from the Secure Enclave (`sc_auth delete-ctk-identity`) and removes its handle. During the handover, ssh signs with the old key through macOS's provider (`/usr/lib/ssh-keychain.dylib`, set in `ssh/defaults`) and macOS's agent. A host that this nimble updates refuses the old key at once (sshd takes no ECDSA key any more, see `nimble harden`), so run `nimble key enclave` on every Mac before `nimble update all`: a Mac that still has only the P-256 key reaches an updated host only with a YubiKey backup. `nimble doctor` names a Mac whose daily key is still the P-256 key.
- **Renewing the keys of a Mac.** A sealed key doesn't expire. `nimble key enclave renew [domain] [--handover 7d]` makes a new daily key and new post-quantum keys for the label whenever you want them, and hands over to them (see the next point). The new keys are in use at once: the new daily key is `~/.ssh/id_ed25519_enclave_<label>`, the new post-quantum keys have the paths of the old ones, and their public keys replace the old ones in `keys/`. The old keys are kept with `.old` before `.pub` and `.enclave`, for example `~/.ssh/id_ed25519_enclave_<label>.old`, and ssh offers each old key after its new one. A renewal is refused while an earlier handover of the same keys is still running.
- **The handover.** A renewal keeps the old key usable on this workstation for the handover time: `--handover` (`14d` by default; `7d`, `2w`, `36h`). A host trusts the new key from its next `nimble update` and stops trusting the old one then, so until every host is updated the old key is what reaches the rest. nimble notes each host whose `nimble update <host>` or `nimble init <host>` succeeded, since its keys were synced, in `cache/handover.yaml`. That record belongs to this workstation and is never committed, so updates run from another workstation don't count. A handover is complete once every managed host that trusts the key has been updated: for a daily key, the managed hosts of the domains with its label; for a backup, every managed host. Hosts in `mode: ssh` have their keys managed by hand and don't count. At the end of every `nimble update` run on hosts, nimble looks at the handovers. A complete handover of a Mac's keys ends there: the files of the old keys are removed (an old P-256 key also from the Secure Enclave), without asking. A complete YubiKey handover is announced, because only the YubiKey itself can drop the old key. A handover past its deadline with hosts still waiting is a warning that names them; nothing is removed on its own then. `nimble key list` and `nimble status` show every handover in progress.
- **Retiring the old key early: `retire`.** `nimble key enclave retire [domain]` removes the old keys of a Mac now, before every host has the new ones. If hosts are still waiting, it names them (afterwards only a YubiKey reaches them) and asks, default no. `nimble key yubikey retire <name>` deletes the old key from the YubiKey, plugged in alone. It asks the same question, checks the YubiKey is `<name>`, and deletes every nimble credential on it except the registered one (`ykman fido credentials delete`).
- **`nimble key yubikey [name]`** sets up and registers YubiKeys, one after another, each plugged in alone. A new YubiKey gets its FIDO2 PIN first (`ykman fido access change-pin`). Then nimble creates a resident key on it (`ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:nimble-backup`: PIN and touch for every use), writes `keys/yubikey/<name>.pub` (one key per file) and commits. A YubiKey that already carries a nimble key is registered with that key, not overwritten. It uses ykman and the workstation's ssh (see [The ssh client](#the-ssh-client)). On Linux, the YubiKey then also gets its post-quantum keys (see [The post-quantum key of a YubiKey](#the-post-quantum-key-of-a-yubikey)). A YubiKey that was registered before gets the ones it lacks when `nimble key yubikey <name>` runs again on Linux.
- **Renewing a YubiKey: `nimble key yubikey renew <name> [--handover 30d]`.** The registered YubiKey `<name>`, plugged in alone, gets a new resident key next to its old one. The new key uses an application of its own, `ssh:nimble-backup-<date>-<time>`, so it doesn't replace the old credential. Its public key replaces `keys/yubikey/<name>.pub`, and the handover starts. nimble first checks that the plugged-in YubiKey is `<name>`. When every host has the new key, `nimble key yubikey retire <name>` deletes the old key from it. The earlier flags `--renew` and `--drop-old` still work, hidden, with a note naming the subcommand. `renew` and `retire` can't be a domain's or a YubiKey's name.
- **Reaching the hosts with a YubiKey: `--yubikey`.** On a new workstation, or when the daily key is lost, add `--yubikey` to a command (`nimble update all --yubikey`). nimble reads the handles of the nimble keys from the plugged-in YubiKey (asking for its PIN), checks that one is a registered backup, and runs every ssh of that command with them: the registered key first, then any older one it still carries during a handover, since hosts not updated yet trust only that. ssh asks for the PIN and a touch for each host; sudo there asks for the admin's password, because the forwarded agent holds no trusted key. The generated ssh config itself offers only the daily key.
- **`nimble key remove <name>`** deletes the public key, forgets a handover of it, and commits. It refuses to remove the last key a domain trusts.
- **Which keys a host trusts**: every YubiKey, plus every daily key (from any workstation) whose label equals its domain's label. `nimble update all` rolls key changes out to the hosts' `authorized_keys` and sudo key files, also on `harden: sudo` hosts.
- **`nimble key list`** shows the keys per domain, the YubiKey backups, this Mac's daily keys and post-quantum keys (each in use, and the old ones of a handover, with a note on a key that any enrolled finger opens), the P-256 keys of its Secure Enclave, and the handovers in progress with the hosts still waiting.
- **Domains**: `nimble domain create <name> [--label L]` adds one (the label defaults to the name, with `_` for `-`: a label has no `-`, because it ends the file name `keys/enclave/<machine>-<label>.pub`). Domains that share a label trust the same daily keys; a label of its own separates them.

### The post-quantum ssh key

Each Mac with macOS 26 or later also has a post-quantum key for each daily key label, of the OpenSSH type `ssh-mldsa87-p384` ([draft-ietf-sshm-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)). It is two keys, ML-DSA-87 and P-384, and both sign every login. nimble uses the OpenSSH that the supported systems ship and adds nothing to it. The OpenSSH source accepts the type by default since 2026-12-07, but no release has it yet. The key is already in place, so that ssh and sshd agree on it at each login as soon as both ends know the type, with nothing to switch on:

- **Making it.** `nimble key enclave` makes the key once, next to the daily key, and adds it to `keys/pq/<machine>-<label>.pub`. The enclave helper `seal/helper/main.swift` keeps it: the ML-DSA-87 key is in the Secure Enclave, and the P-384 key is sealed there with ML-KEM-1024 + P-256, because the Secure Enclave has no P-384: the seal opens only with two keys of the Secure Enclave, an ML-KEM-1024 key and a P-256 key, the only curve it has. HKDF-SHA512 derives the AES-256-GCM key of the seal from both shared secrets. The handles are in `~/.ssh/id_mldsa87_p384_<label>.enclave` and work only on this Mac. A key that an older nimble made, with a seal of P-256 alone, no longer works: nimble names the two files to remove, and `nimble key enclave` then makes the key again. The public key is `~/.ssh/id_mldsa87_p384_<label>.pub`. nimble compiles the helper with `swiftc` from the Xcode Command Line Tools and signs it ad hoc. Without macOS 26 or the tools, nimble says so. The daily key needs them too, so such a Mac reaches the hosts with a YubiKey backup.
- **Signing.** `nimble agent` lists the key in front of the keys of macOS's agent and signs with it in the enclave helper: one Touch ID for both keys, the dialog saying what for, as for the daily key. An ssh that doesn't know the type skips the key in the list without a word.
- **Hosts.** A host whose OpenSSH has the type authorizes only these keys for the login (`authorized_keys`), also at the bootstrap, and no Ed25519 key: the highest standard the host accepts, and only that. A host whose OpenSSH doesn't have the type gets no line of it. `nimble harden` says which keys this host takes. sudo takes these keys on every host, whatever its OpenSSH has: nimble-sudo-confirm verifies them in Go (see [sudo with the hardware key](#sudo-with-the-hardware-key)).
- **The workstation.** The ssh config names the key first for each host of its domain, before the `ssh-mldsa44-ed25519` key and the daily key, when the `ssh` of the workstation accepts the type (`ssh -G`). A host that doesn't take it refuses it, and ssh goes on with the daily key, with no Touch ID for the refused key. An older `ssh` doesn't get the line: it couldn't offer the key, and it would print "no such identity" at every login. During the handover of a renewal, the config names the old key after the new one. `nimble apply` and `nimble update` write the config again after they bring Homebrew's OpenSSH up to date.
- **Removing it.** `nimble key remove <machine>-<label>` removes the daily key of an old Mac together with its two post-quantum keys. `nimble key remove pq/<machine>-<label>` removes only the `ssh-mldsa87-p384` key.

Tested on 2026-12-11: OpenSSH 9.2p1 (Debian 12), 10.0p2 (Debian 13), 9.6p1 (Ubuntu 24.04) and 10.2p1 (Ubuntu 26.04) skip the line in `authorized_keys` and log nothing about it, and their `ssh-add` skips the key in the agent's list. With OpenSSH from its development branch on both ends, the login used the post-quantum key. With that ssh and an sshd of the four releases, the login fell back to the next key.

The package `seal/sshkey` writes and reads the public key and the signature (`seal/sshkey/composite.go`) and verifies a signature with Go's `crypto/mldsa` and `crypto/ecdsa`. It has no private keys, so that a program that only verifies, such as `nimble-sudo-confirm`, links nothing else of nimble. The package `seal` makes, seals and uses the private keys. Its tests check the example key of the draft and a signature that OpenSSH made. The host test prints for each release whether its OpenSSH accepts the type, and the weekly Distros run lists this in its summary. `nimble key pq-check` (hidden) builds the helper, makes a throwaway key and signs with it twice: the second time with a second build of the helper. It shows that the helper works and that a key is not bound to the binary that made it.

Another Go program can use the same key with the helper (`seal.BuildHelper`). `Helper.Sign` makes the ssh signature. `Helper.SignUnseal` is for a program that makes the P-384 signature itself: after one Touch ID, the helper signs a message with the ML-DSA-87 key and gives the opened P-384 key to the program, for one signature. The helper makes no P-384 signature then. nimble checks the ML-DSA-87 signature and the P-384 key against the public key before it returns them. The terminal login of nimblesec uses it.

### The ssh-mldsa44-ed25519 key

OpenSSH 10.6p2 has a second composite type of the same draft, `ssh-mldsa44-ed25519`: ML-DSA-44 + Ed25519, both of which sign every login (label `COMPSIG-MLDSA44-Ed25519-SHA512`). Debian testing and the Ubuntu development release ship it, and no supported release does yet. It is the level below `ssh-mldsa87-p384`: a host whose sshd has `ssh-mldsa44-ed25519` but not `ssh-mldsa87-p384` takes only keys of this type for the login, and only this host key type. So every Mac label and every YubiKey backup also gets a key of this type, before a supported release ships it:

- **Making it.** `nimble key enclave` makes the key once for each label, next to the `ssh-mldsa87-p384` key, and adds it to `keys/mldsa44-ed25519/<machine>-<label>.pub`. The Secure Enclave has neither ML-DSA-44 nor Ed25519, so nimble makes the key in Go (Go's `crypto/mldsa` and `crypto/ed25519`), and the enclave helper seals it with ML-KEM-1024 + P-256 of the Secure Enclave, the same seal as for the daily key (HKDF-SHA512, AES-256-GCM). The sealed key and the handles are in `~/.ssh/id_mldsa44_ed25519_<label>.enclave` and work only on this Mac. The public key is `~/.ssh/id_mldsa44_ed25519_<label>.pub`.
- **Signing.** `nimble agent` lists the key after the `ssh-mldsa87-p384` key. For a signature, the helper opens the seal after one Touch ID, checks that the Ed25519 half belongs to the public key and gives the key to nimble, which signs with both halves in Go and checks the signature before it answers.
- **The workstation.** The ssh config names the key after the `ssh-mldsa87-p384` key and before the daily key, when the `ssh` of the workstation accepts the type (`ssh -G`). During the handover of a renewal, it names the old key after the new one.
- **Removing it.** `nimble key remove mldsa44-ed25519/<machine>-<label>` removes only this key.

The package `seal/sshkey` writes and reads the public key and the signature and verifies it (`seal/sshkey/mldsa44.go`). The package `seal` makes the private key and signs with it (`seal/mldsa44.go`). Its tests check the example key of the draft and a signature that `ssh-keygen` of OpenSSH 10.6p2 made, and `ssh-keygen -Y verify` of OpenSSH 10.6p2 accepted a signature that nimble made. Tested on 2026-12-12 in Debian testing: ssh of OpenSSH 10.6p2 logged in through `nimble agent`, which signed with ML-DSA-44 + Ed25519 in Go, to an sshd of OpenSSH 10.6p2 that takes only `ssh-mldsa44-ed25519` and has a host key of the type. The host test checks on each release that `authorized_keys`, the login and the host key are of the level that its sshd takes.

### The post-quantum key of a YubiKey

A host whose sshd takes only `ssh-mldsa87-p384` trusts no Ed25519 key, so the Ed25519 key of a YubiKey backup doesn't open it. Each YubiKey backup therefore also gets a key of this type. A YubiKey 5 has no ML-DSA-87 and no ML-KEM-1024 (Yubico's post-quantum YubiKey is in a public beta since 2026-11-03, which the central security watch follows), so the key is built from what the YubiKey has:

- **P-384, PIV slot 9a.** The P-384 half of the key is made in the YubiKey and never leaves it. It signs the SHA-384 hash of the composite message. Policy: the PIV PIN once per session, a touch for every signature.
- **ML-DSA-87, sealed for the YubiKey.** nimble makes the ML-DSA-87 key in Go and keeps only its 32-byte seed, sealed with HPKE (KEM `MLKEM1024-P384`, KDF HKDF-SHA512, AEAD AES-256-GCM, from Go's `crypto/hpke`). The ML-KEM-1024 half of the KEM key comes from the hmac-secret of a FIDO2 credential on the YubiKey (relying party `nimble:ssh`, HKDF-SHA512). The P-384 half is a second P-384 key of the YubiKey, in PIV slot 9d (policy: PIN once, no touch, because the FIDO2 assertion asks for a touch already). The seal opens only with both: the FIDO2 PIN and a touch for the hmac-secret, and the PIV PIN for the ECDH of slot 9d.
- **Making it.** `nimble key yubikey <name>` on Linux, with the YubiKey plugged in alone. A PIV PIN or PUK that still has its factory value (123456, 12345678) is replaced first, because anyone could use it: with the PUK, anyone can set a new PIN. The PIV management key stays the factory key unless the YubiKey has another one, which nimble then asks for. A slot that already holds a key is replaced only after a confirmation. Before nimble writes the files, it opens the new seal with the YubiKey once.
- **The inventory.** `keys/yubikey-pq/<name>.pub` is the public key, comment `yubikey-<name>`. `keys/yubikey-pq/<name>.yubikey` is the record: the serial number, the FIDO2 credential ID, the public keys and the sealed seed. The record holds no private key in clear, so it is committed with the inventory, and any Linux workstation signs with the YubiKey plugged in. Every domain trusts the key for the login and for sudo, as the other backups.
- **Signing.** `nimble agent` on Linux, in a terminal, lists the key and signs with it: it opens the YubiKey of the record through pcscd, asks for the PIV PIN on the terminal, gets the hmac-secret (FIDO2 PIN, touch), opens the seed, signs with ML-DSA-87 in Go and with P-384 in slot 9a (touch), and checks the composite signature against the public key before it answers. Without a terminal, the agent lists none of these keys.
- **The `ssh-mldsa44-ed25519` key.** The YubiKey also gets a key of this type, in the same run (the PIV PIN and the hmac-secret are asked for once). nimble makes the ML-DSA-44 + Ed25519 key in Go and seals the whole key (64 bytes) for the same sealing key as the ML-DSA-87 seed: HPKE `MLKEM1024-P384`, HKDF-SHA512, AES-256-GCM, ML-KEM-1024 from the hmac-secret and P-384 of PIV slot 9d. It is in `keys/yubikey-mldsa44-ed25519/<name>.pub`, with its record `<name>.yubikey`. A signature needs the PIV PIN, the FIDO2 PIN and one touch, for the hmac-secret: the YubiKey makes no signature itself. A YubiKey whose `ssh-mldsa87-p384` key is registered gets this key when `nimble key yubikey <name>` runs again on Linux.
- **pcscd.** nimble talks to pcscd itself, in Go (`seal/internal/pcsc`, no cgo): it speaks the protocol 4.4 of pcsc-lite and takes 4.5 or 4.6 when pcscd names one of them (pcscd 2.3.3 of Debian 13 speaks only 4.5). The PIV commands are in `seal/internal/piv`. `test/pcscd.sh` runs them against the real pcscd of each supported release, with a simulated YubiKey in the virtual reader of vsmartcard.
- **Removing it.** `nimble key remove <name>` removes the three keys of the YubiKey `<name>` and the records. `nimble key remove yubikey-pq/<name>` removes only the `ssh-mldsa87-p384` key, and `nimble key remove yubikey-mldsa44-ed25519/<name>` only the `ssh-mldsa44-ed25519` key.
- **Not yet.** A Mac can't make or use these keys: PIV on macOS goes through its own smart card framework, not pcscd. `--yubikey` still offers only the Ed25519 key, so it doesn't reach a host whose sshd takes only `ssh-mldsa87-p384` or `ssh-mldsa44-ed25519`. No OpenSSH release knows `ssh-mldsa87-p384` yet, so a login with that key needs OpenSSH from its development branch on both ends. And no real YubiKey has made or used the keys yet: the tests use a simulated YubiKey.

### SSH host CAs

An SSH host CA vouches for the host keys of a group of hosts with certificates. ssh then checks such a host by its certificate, not by a host key it saw before. nimble makes neither the CA nor the certificates: it trusts the CA's line and checks the certificates.

- **The inventory.** `keys/hostca/<name>.pub` holds one line, as the CA prints it: `@cert-authority <host patterns> <key type> <key> [comment]`. A pattern has `*` and `?`, and a leading `!` excludes. A pattern that matches any host, such as `*`, is refused. `nimble key hostca <name> '<line>'` adds a CA or replaces its line, `nimble key hostca <name> --remove` removes it, and `nimble key hostca` lists the CAs and the hosts each vouches for.
- **The hosts.** `nimble host set <host> fqdn=<name>` names the host as its certificate does. A host whose `fqdn` a CA's patterns match is checked by its certificate alone, on the workstation and on every host that reaches it (see [ssh config](#ssh-config)). A host without `fqdn`, or outside the patterns, keeps its `known_hosts`.
- **known_hosts.** nimble writes the CA lines into `~/.nimble/cache/known_hosts`, on the workstation and on the hosts (the snapshot carries `keys/hostca/`). Without a CA, the file goes.
- **The order.** Add the CA line and the `fqdn` after the host offers its certificate: until then ssh refuses the host. Before the CA line reaches a machine, ssh there still checks the host by its plain host key in `known_hosts`, also when the host offers a certificate.
- **The audit.** harden's audit on a host with such an `fqdn` checks its certificate (see [The audit](#the-audit)), and reports it 30 days before it ends.

## Tokens

A token is a secret such as the API key of a provider. nimble keeps it in one of two forms:

| Form | Where | Shared | Opened by |
|---|---|---|---|
| Sealed | `tokens/<name>.yaml` in the config repo (`--local`: `~/.config/nimble/tokens/`) | yes: `nimble push` publishes it, and `nimble update <host>` sends it to the hosts in their snapshot | a registered sealing key: Touch ID on a Mac, PIN and touch on a YubiKey |
| Clear text | `~/.config/nimble/tokens/<name>`, mode 600 | never | nothing: the file content is the secret |

### Sealing keys

A sealing key is a post-quantum hybrid key: ML-KEM-1024 together with P-384. It opens what is sealed for it, so it is a key of its own: the daily ssh keys only sign. `keys/seal/` in the config repo lists the public keys, one YAML file each.

- **`nimble token key enclave`** (macOS 26 or later) creates the sealing key of this Mac unless it has one. A key that an older nimble made, with a seal of P-256 alone, no longer opens: `nimble token key remove enclave/<machine>` removes it first. The enclave helper (see [The post-quantum ssh key](#the-post-quantum-ssh-key)) makes an ML-KEM-1024 key in the Secure Enclave and a P-384 key that it seals in the same way as the P-384 key of the post-quantum ssh key (ML-KEM-1024 + ECC), all with Touch ID for every use. The handles of these keys work only on this Mac and stay in `~/.config/nimble/keys/<id>.enclave` (mode 600). One Touch ID tests that the key opens a test seal. Then nimble writes `keys/seal/enclave/<machine>.yaml` (the public key and the ID) and commits. The helper needs the Xcode Command Line Tools. Only the fingers enrolled when the key is made open it (see "Which fingers open a key" in [Keys and domains](#keys-and-domains)).
- **`nimble token key enclave renew`** replaces the sealing key of this Mac. It makes a new key, tests it with one Touch ID, and registers it under the name of the old one in `keys/seal/enclave/<machine>.yaml`. Then it seals every token that `nimble token list` shows again for the keys registered now: the old key opens each token, with one Touch ID for each one that no grant answers, or a registered YubiKey opens it when the old key doesn't open any more. Last, it removes the old key's file, and with it the old key in the Secure Enclave: its handle is the only way to it. If a token can't be read or sealed again, the old key stays on this Mac, and the command run again finishes the renewal without another new key. Then `nimble push` publishes the new key and the tokens.
- **`nimble token key yubikey <name>`** creates a FIDO2 credential with the hmac-secret extension on the plugged-in YubiKey (`fido2-cred -M -h -v … eddsa`, relying party `nimble:seal`; the credential is not resident, and its own key is an Ed25519 key, which needs YubiKey firmware 5.2 or later; nimble never uses its signatures). A credential that an older nimble made with a P-256 key (`es256`) keeps working, because only its hmac-secret counts. nimble asks the YubiKey for the hmac-secret of a fixed salt (`fido2-assert -G -h -p -v`: PIN and touch) and derives the ML-KEM-1024 + P-384 key from it (HKDF-SHA512, then `DeriveKeyPair` of HPKE). It writes the public key and the credential ID to `keys/seal/yubikey/<name>.yaml`. The tools come from libfido2 (`fido2-tools` on Debian), which `nimble apply` installs.
- **`nimble token key list`** shows the registered keys, marks the one of this Mac, and lists the key files of this Mac. **`check`** seals a test key for each sealing key this machine reaches, opens it with the key and compares. **`remove`** retires one.

### The sealed file

```yaml
# A token sealed by nimble (nimble token): only the keys under recipients open it.
nimbleToken: 1
name: cherry
created: 2026-11-24T06:00:00Z
labels:
  domain: nimblescape.io
  provider: cherry
recipients:
  enclave/hs-mbp: enclave <public key> <handle> <enc> <wrapped data key>
data: <nonce and ciphertext>
```

Version 1 is one fixed set of algorithms; other algorithms make a new version:

1. A new random data key encrypts the secret: AES-256-GCM with a random nonce. The name and the labels are its additional data, so a changed name or label makes the token unreadable.
2. For each recipient, HPKE (RFC 9180) in base mode encapsulates to the recipient's public key with the KEM ML-KEM-1024 + P-384 (MLKEM1024-P384 of draft-ietf-hpke-pq) and the KDF HKDF-SHA512, info `nimble seal 1`. Its exporter gives the key-wrapping key (context `key-wrapping key`, 32 bytes), which encrypts the data key with AES-256-GCM. `enc` (the ML-KEM-1024 ciphertext and an ephemeral P-384 point) goes into the stanza. All of it is the Go standard library: `crypto/hpke`.

A token stays safe as long as one of ML-KEM-1024 and P-384 holds.

Sealing needs only the public keys, so a token is sealed for every registered key at once, without Touch ID. nimble reads and writes the file with its own strict reader: top-level `key: value` lines and the two maps, no quotes, no flow style, no anchors. Binary values are base64. Any file that doesn't start with `nimbleToken:` (after comments) is a token in clear text.

### Opening

A sealed token opens with the first of these that reaches one of its recipients:

1. the agent at `SSH_AUTH_SOCK`: a `nimble agent` — on the Mac the one launchd runs, on a host the one forwarded over ssh (see below). It comes first because it keeps the grants: within one, the token opens without Touch ID;
2. the Secure Enclave of this Mac: the key file with the recipient's ID. The enclave helper decapsulates in the Secure Enclave and opens the sealed P-384 key for its key agreement, after one Touch ID. It returns the two shared secrets, and Go's HPKE derives the key-wrapping key from them;
3. a plugged-in YubiKey: the hmac-secret gives the private key back (PIN and touch).

A key that the agent tried and failed with (Touch ID cancelled) isn't tried again here: that would only ask a second time.

A token in clear text opens only when no other user can read its file. nimble never writes one into the config repo, and refuses one it finds there.

### Commands

- **`nimble token add <name> [key=value…]`** asks for the secret (or reads it from stdin), seals it for every key in `keys/seal/`, writes `tokens/<name>.yaml` and commits. `--local` keeps the sealed token on this machine; `--clear` keeps it in clear text on this machine. On a Mac without a sealing key, it offers to create one first.
- **`nimble token seal <name|path> [key=value…]`** seals a token in clear text in its place, for example the file of another program: `nimble token seal ~/.nimblesec/nimblescape.io/cherry provider=cherry domain=nimblescape.io`.
- **`nimble token print <name|path>`** writes the secret to stdout (a line break only on a terminal). **`nimble token run <name|path>=<VARIABLE>… -- <command>`** puts the secrets into environment variables and runs the command in place of nimble.
- **`nimble token reseal [name|path|folder…]`** opens each sealed token and seals it again for the keys registered now: after a new Mac's `token key enclave`, or a `token key remove`. Without arguments it takes every token whose keys differ.
- **`nimble token list [folder…]`** shows the tokens, their labels, their recipients and which of those this machine reaches. **`nimble token remove`** deletes one, also one that nimble can't read (an older format), with its program in `~/.local/bin` and git's credential helper on this machine: the command and git are back to their own login (`gh auth login`), and apply doesn't offer to seal gh's login again. The other machines drop theirs with `nimble update`, after `nimble push`.
- **`nimble token setup`** does on a Mac what `nimble apply` does for tokens there (see [Set up by nimble](#set-up-by-nimble)).

Every command takes a name (`~/.config/nimble/tokens` first, then `tokens/`) or a path.

### Set up by nimble

Nothing of this is run by hand: `nimble apply` (and `nimble update`) set it up on the Mac workstation and on every host.

**On a Mac:**

- **The agent.** A launchd agent of the user, `com.nimblescape.nimble.agent` (`~/Library/LaunchAgents/com.nimblescape.nimble.agent.plist`), runs `nimble agent`: at login, again when it ends, and anew after `nimble upgrade` or a rebuild from `NIMBLE_SRC`. It stands in front of macOS's own ssh agent, the `SSH_AUTH_SOCK` launchd gives it. Its log is `~/.nimble/cache/agent/agent.log`.
- **The shells.** The managed `~/.zshenv`, `~/.bashrc` and `~/.profile` set `SSH_AUTH_SOCK` to the agent's socket while it is there. So every ssh — `ssh swan`, `nimble update swan` — uses it and forwards it to the managed hosts.
- **The sealing key.** If no registered sealing key is in this Mac's Secure Enclave, apply offers to create it (`token key enclave`, one Touch ID) — on a terminal; without one, apply says to run `nimble token setup`.
- **gh's login.** When gh is logged in and no sealed token stands in for it, apply offers to seal its token as `tokens/gh.yaml` (labels `host=github.com command=gh env=GH_TOKEN git=github.com+gist.github.com user=<login>`). It opens the sealed token once to check it (Touch ID), commits it, and only then runs `gh auth logout`. `nimble push` takes it to the other machines. The default is no: sealing logs gh out, and what changes gh's own login — `gh auth refresh`, to add a scope — doesn't work with a sealed token.

Both questions are asked until one is answered with no. That no is kept on this Mac (`~/.nimble/cache/declined/`), and apply leaves the question out from then on; `nimble token setup` asks again, and a yes there takes it back.

These steps come last in `nimble update`. If the update installed another nimble, a build from `NIMBLE_SRC` or a release, the new one runs them in a process of its own (`nimble token setup`): the running one still has the old code, and a key or token in its format may be one the new version doesn't read.

**Grants.** After one use confirmed with Touch ID (or a YubiKey), the agent keeps that token's key-wrapping key in memory — never on disk — for `tokenGrant` of `nimble.yaml` (default `15m`; `0` asks every time; at most `12h`). Every later use of the token extends the grant by another slice, so a token in steady use asks once. A grant is per token: one Touch ID never opens another token. Locking the screen ends every grant (checked every two seconds), and so do sleep and hibernation (the monotonic clock stops while the Mac sleeps, the wall clock doesn't). The next use asks for Touch ID again. The agent reads `tokenGrant` anew for every grant, so a change needs no restart.

macOS remembers a Touch ID for a Secure Enclave key per process: a long-running agent, asked once, would be answered by the key without Touch ID from then on — after a lock, after the grant ran out. So the agent opens every stanza that no grant answers in a process of its own (`nimble token kek`, hidden), which asks for Touch ID anew and ends. The grants are the only reuse.

**Who is asking.** The Touch ID dialog of macOS says by itself only which program asks, not what for. So nimble puts the reason into the dialog itself, for every key use: of a token, of the daily key and of the post-quantum key. The enclave helper evaluates one authentication context (`LAContext`) whose `localizedReason` says what and, on a line of its own, who asks. macOS shows it after its own words, which name the helper (the period is part of macOS's wording):

```text
nimble-enclave is trying to open token gh
for git in iTerm.
```

The helper evaluates the context once for each request, and the request's keys use it: one Touch ID for each use, and no later use reuses it. The context allows no reuse time (`touchIDAuthenticationAllowableReuseDuration` is 0), so a finger that was on the sensor before the request, for example to unlock the Mac, doesn't answer it.
Who asks is the program and where it was started: the first app up its parent processes ("in iTerm", "in Visual Studio Code", "in claude") — an app's own program, in its `Contents/MacOS`, not a command-line tool it ships (`/usr/bin/git` runs Xcode's git, `Xcode.app/Contents/Developer/usr/bin/git`, which is git, not Xcode) — a nimble command ("for nimble update"), else the first program that isn't a shell or a helper ("in tmux"). For a request through an ssh session it is that `ssh` ("for ssh to swan in iTerm"); a request through a shared connection (ssh/defaults: `ControlMaster`) comes from its background process, `ssh: <control path> [mux]`, whose host nimble finds by comparing that path with the one `ssh -G` gives each host ("for ssh to swan"); a key nimble uses itself, not through the agent, names nimble's own command ("for nimble token print in iTerm").

**Signatures with the daily key.** The agent holds this Mac's daily keys and post-quantum keys: it lists them in front of the keys of macOS's agent and makes their ssh signatures itself: ssh logins, and the sudo confirmation of nimble-sudo-confirm through a forwarded agent. Its dialog then says what for and who asks — "log in as debian / for ssh to swan in iTerm", "confirm sudo / for ssh to swan in iTerm", or "sign / for git in iTerm" for any other data. The data says what it is: an ssh login names the user, and the sudo confirmation has its own form (see [sudo with the hardware key](#sudo-with-the-hardware-key)). For a daily key, the enclave helper opens the sealed Ed25519 key after one Touch ID; Go checks it against the public key, signs with it (`ssh-ed25519`) and clears it. The helper is a process of its own, which asks for Touch ID anew. Signatures get no grant: every login and every sudo asks. On Linux in a terminal, the agent also lists the post-quantum keys of the YubiKey backups and signs with them (see [The post-quantum key of a YubiKey](#the-post-quantum-key-of-a-yubikey)). The YubiKey backups (`sk-ssh-ed25519`) and every other key go to macOS's agent as before, also the old P-256 key of the Secure Enclave that a handover still keeps (ssh adds it there through macOS's provider). A test logs in to a local sshd through the agent with an Ed25519 key.

For every key use it sees, the agent writes a line into its log (`~/.nimble/cache/agent/agent.log`):

- a sealed token: `request: open token gh for git in iTerm`, `request: open token gh for ssh to swan in iTerm` — the name of the token is what the requester says;
- an ssh login: `signed: log in as debian for ssh to swan in iTerm — the daily key ssh`;
- a sudo confirmation: `signed: confirm sudo for ssh to swan in iTerm — the daily key ssh`;
- any other signature: `signed: sign for git in iTerm — the daily key ssh`;
- a signature with another key: `… (macOS's agent signs)`.

The agent finds who asks from the process at the other end of its socket (`LOCAL_PEERPID`) and its parents, only for a request that may ask for Touch ID. A request answered within a grant is logged as such (`answered within the grant: …`).

**Programs, from the token's labels** — on the Mac and on every host:

- `command` and `env`: a program of nimble's in `~/.local/bin`, which comes first in every shell's PATH, interactive or not, stands in for the command: `exec nimble token run gh=GH_TOKEN -- /opt/homebrew/bin/gh "$@"` (the real one by its full path). So every caller gets the token — the terminal, scripts, editors, Claude Code. The secret lives in that one process's environment, not in the shell's. Tab completion is the exception: cobra's `__complete`, which the shells' completion scripts run at every Tab, goes to the real command without the token, so a Tab never asks for Touch ID or stretches the grant (and the shells make their completion caches with the real command too). apply writes it once the command is installed and removes it with the token; a file in `~/.local/bin` that nimble didn't write is left alone (with a warning).
- `git`: hosts joined by `+` (a label has no commas). For each, `~/.gitconfig` gets a credential helper that is the only one for that host: `nimble token git-credential <name>`, which answers git with the token (and the label `user` as the name). It goes again when the token goes.

**On a host:** its snapshot brings the sealed tokens, so apply sets the same programs in `~/.local/bin` and git helpers up there; the tokens open through the agent forwarded from the Mac, with Touch ID on the Mac — within the grant, not even that. Once a sealed token stands in for gh (label `command=gh`), apply logs gh out on the host: its login was a token in clear text in `~/.config/gh/hosts.yml`. A host that isn't reached through the agent (no ssh login from the Mac) opens nothing: the programs then say that no key reaches the token.

### nimble agent

`nimble agent` is an ssh agent in front of the one in `SSH_AUTH_SOCK`. It passes every ssh request (logins, sudo on the hosts) to that agent unchanged. It also answers two extension requests (`SSH_AGENTC_EXTENSION`) itself:

- `seal-keys@nimblescape.com` lists the keys it opens tokens with: the sealing keys of this Mac, and `fido2` when it runs in a terminal and a YubiKey is plugged in.
- `seal-kek@nimblescape.com` opens one recipient stanza (its `enc`), after Touch ID (or the YubiKey's PIN and touch), and returns only the key-wrapping key of that stanza.

It listens at `~/.nimble/cache/agent/agent.sock` (folder mode 700). On a Mac launchd runs it and the shells point `SSH_AUTH_SOCK` at it (see [Set up by nimble](#set-up-by-nimble)); by hand, `nimble agent` in a terminal and `export SSH_AUTH_SOCK=~/.nimble/cache/agent/agent.sock` do the same. ssh uses it and forwards it to the managed hosts (`ForwardAgent yes`). It keeps the grants. A program on a host then opens a token sealed for this Mac — the host has the sealed tokens of `tokens/` in its snapshot, so `nimble token print gh` finds one by name there: the private key stays on the Mac, the secret is never written to a file on the host, and each request asks for Touch ID on the Mac, its dialog naming the token and the host (see "Who is asking") — within the grant, not even that. A forwarded agent reaches only the processes of that ssh login, while the login lasts.

### For other programs: the package seal

`github.com/nimblescape/nimble/seal` is the package of this module that other Go programs import. It uses only the standard library and builds with `CGO_ENABLED=0`:

| Function | Does |
|---|---|
| `Load(path)` | reads a token file: sealed, or else in clear text |
| `(*Token).Open()` | returns the secret (the order of [Opening](#opening)); errors wrap `ErrNoKey` |
| `Find(labels)`, `Get(name)`, `List()` | search `~/.config/nimble/tokens` and `tokens/` (sealed only) |
| `FindIn(dir, labels)`, `GetIn(dir, name)`, `ListIn(dir)` | the same in a folder of the program's own |
| `Recipients()` | the keys in `keys/seal/` |
| `Seal(name, labels, secret, recipients)`, `Clear(name, secret)`, `(*Token).Reseal`, `(*Token).Save(path)` | write tokens (mode 600) |

nimblesec, for example, keeps its provider token in `~/.nimblesec/<domain>/<provider>` and opens it with `Load` and `Open`.


## Services: the Claude Code server

`nimble service add claude [owner/name] [--host h]` runs a [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) server for a repo on a Debian host — from the workstation with `--host`, or on the host itself (the workstation reads the change back, see "Changes made on a host"). Inside a checkout, its GitHub repo is the default; the repo must exist on GitHub. The host needs `gh` (`nimble tool select`, check `gh`). The service is recorded in the host file, from the workstation the host is updated, and then, on the host as root:

1. **Service user** `claude` with a locked password and home `/home/claude` (0750). sshd gets `DenyUsers claude` (`/etc/ssh/sshd_config.d/90-nimble-deny-claude.conf`), so it never logs in over SSH.
2. **Claude Code** for that user, with Claude Code's installer.
3. **Admin access**: the admin user joins group `claude`; claude gets the admin's git name and email and, once, the admin's Claude Code settings.
4. **Logins**, asked for once: a GitHub fine-grained token limited to the repos it serves (not shown while pasted; stored by `gh` in claude's home), then the Claude login (`claude auth login`).
5. **Checkout** in `/home/claude/<owner>/<name>`, with `.claude/worktrees/` excluded from git.
6. **First run**, the first time only: `claude remote-control --spawn=worktree` once in the terminal, to answer its questions; Ctrl+C ends that run, not nimble.
7. **systemd unit** `/etc/systemd/system/claude-<owner>-<name>.service`: `claude remote-control --spawn=worktree` as user claude in the checkout, restarted on exit, stopped with SIGINT so sessions can reconnect. Enabled and started.

A service change is committed to the host file only once it worked on the host; a failed one leaves the inventory as it was. An existing unit that already runs a Remote Control server in the same checkout is offered for replacement. `service disable` stops the unit and keeps it installed; `service enable` starts it again; `service remove` removes the unit and deletes the checkout unless it has uncommitted or unpushed work or session worktrees, or can't be checked (`--force` deletes anyway). The user and its logins stay. `nimble update` runs `service sync`, which enables or disables installed services to match the host file; it never installs, because installing asks for logins.

## Checking: status and doctor

Both take host names or `all`; they then run on the hosts over SSH.

**`nimble status`**: this machine (system, host file — or, without one, the default template —, config: branch, commit, uncommitted changes and sync with GitHub as of the last fetch, or the snapshot and whether the host file was changed there), the login shell against the template, each tool against what is wanted (for the languages: the installed default against the pin), on Debian whether nimble-sudo-confirm is installed, on a host each service of its host file (installed, enabled and running as the host file says — otherwise what to run), and the lines other tools added to the dotfiles. It exits with 1 when something differs.

**`nimble doctor`**: the YAML is valid; the dotfiles are managed by nimble (zsh's only where zsh is); the zsh launcher works; every link is in place; the git identity. On a Mac: the daily key per label (the sealed Ed25519 key in `~/.ssh`, and not still the P-256 key of the Secure Enclave), the old keys that a handover keeps, the keys and the sealing key that any enrolled finger opens (see "Which fingers open a key"), the YubiKey backups, Touch ID for sudo (and iTerm2's setting that hides the Touch ID prompt), the ssh config include, a trusted key in the SSH agent. On Debian: the hardening files, the sudo group (the admin and `sudoAllowed` accounts), root lock, the forwarded agent, and the audit.

## nimble itself

- **`nimble version`** prints the version, platform and how it was installed: `brew` (in Homebrew's prefix), `apt` (a Debian package), `source` (`NIMBLE_SRC` points at nimble's source) or `installer`; and the newest release.
- **`nimble upgrade`** follows that channel: `brew upgrade nimble`, `apt-get install --only-upgrade nimble`, a rebuild from source, or the installer's way: download the newest release for this platform, check it against the release's `checksums.txt` and replace the binary, on Linux also `nimble-sudo-confirm` next to it. `nimble update` on a workstation does the same when a newer release exists.
- **From source**: with `NIMBLE_SRC` pointing at a checkout of nimble and Go installed, `nimble upgrade` and every apply rebuild `~/.local/bin/nimble` (`go build` with the version from `git describe`), on Linux also `~/.local/bin/nimble-sudo-confirm`, and hosts get a Linux build of both.
- **nimble-sudo-confirm** is a program of its own (`cmd/nimble-sudo-confirm`, which runs only `pkg/sudoconfirm`). The release builds it for Linux, and the Linux archives and the Debian package have it next to nimble.
- **Tests**: `go test ./...`; `test/host.sh`, which sets a host up in Debian and Ubuntu containers the way a workstation does: apply, the full hardening and its audit, sudo confirmed through an SSH agent by nimble-sudo-confirm (every form of sudo with the `ssh-mldsa87-p384` key of `test/agent`, an Ed25519 key below that standard refused, a key line with options refused, another user's agent refused), and the commands that run under sudo; and `test/workstation.sh`, which makes a fresh Debian or Ubuntu container the first workstation: `init --new` (refused until git knows who commits), the ssh client and ykman from apt, `host create` and the ssh config it generates for a managed host and an ssh entry, then the hardening of the workstation, the second time through `nimble init` with sudo confirmed by the key in the agent. The workflow `Test` runs the unit tests and both container tests on the oldest supported releases (Debian 12, Ubuntu 24.04) on every push and pull request. `test/pcscd.sh` runs nimble's pcscd client and the two post-quantum keys of a YubiKey against the real pcscd of a release, with a simulated YubiKey in the virtual reader of vsmartcard (`vsmartcard-vpcd`); the workflow runs it with the other container tests.
- **Supported releases**: Debian 12 (bookworm) and newer, Ubuntu 24.04 and newer (LTS and interim releases while Canonical supports them). `test/images.sh` finds them anew on every run — the Debian releases Docker Hub has from 12 on, the supported Ubuntu releases from 24.04 on from Canonical's release lists — so a new release (Debian 14, Ubuntu 26.10) is covered the week its image appears. The workflow `Distros` runs every Monday: the three container tests on each of them, on amd64 and arm64, with the images freshly pulled, plus the releases in development (`debian:testing`, `ubuntu:devel`) as an early warning that doesn't fail the run. A failure opens an issue, or comments on the open one.
- **The Secure Enclave**: it has P-256 as its only curve, so nimble seals a key there with ML-KEM-1024 + P-256 (the P-384 half of the post-quantum ssh key and of the token seal of a Mac), and only as long as the Secure Enclave has no stronger curve. Today its key types are `MLDSA65`, `MLDSA87`, `MLKEM1024`, `MLKEM768` and `P256`. A new type such as `P384`, `P521` or `Curve25519` is the point to move the seal to it.
- **What is watched, and where**: what nimble's cryptography depends on outside nimble is watched centrally in `nimblescape/security-watch`. This covers the post-quantum key exchanges and key types that the OpenSSH of each supported release accepts by default, the key types of the Secure Enclave (Apple's documentation of CryptoKit), the post-quantum state of the YubiKey (yubikit, python-fido2 and Yubico's page of the beta), D. J. Bernstein's blog and microblog, and the other sources. The central watch opens an issue for each change, with the recommended action, and nimble adapts to it. nimble follows stock OpenSSH: when a supported release accepts `ssh-mldsa44-ed25519`, its hosts take only these keys from the next `nimble update`, so every Mac and YubiKey must have one by then. When a release accepts `ssh-mldsa87-p384`, that is the point to confirm a login with it and run `nimble key pq-check`. When the post-quantum YubiKey ships, that is the point to move the YubiKey path to ML-DSA-87 and ML-KEM-1024 in the key itself. nimble's own weekly run (`Distros`) tests only nimble's own code on each release, and its failures open an issue that is assigned to the account in `NOTIFY` of the workflow, so GitHub mails it (Settings, Notifications, Email for "Participating").
- **Releases**: tagging `vX.Y.Z` builds binaries for macOS and Linux (amd64, arm64), Debian packages and `checksums.txt` with GoReleaser and publishes them as a GitHub release.

## Reference: environment and files

### Environment variables

| Variable | Used for |
|---|---|
| `NIMBLE_HOME` | the config repo (default `~/.nimble`); the dotfiles set it. Hosts always use `~/.nimble` |
| `NIMBLE_SRC` | a checkout of nimble's source: development builds |
| `GITHUB_TOKEN` | GitHub API requests (release lists, version check), to avoid rate limits |
| `VISUAL` | the editor for `edit` commands where VS Code isn't used (default `vi`) |
| `NVM_DIR` | nvm's folder (default `~/.nvm`) |
| `XDG_CONFIG_HOME` | where uv keeps its global Python pin, and nimble the tokens of this machine (`nimble/tokens`) |
| `SSH_AUTH_SOCK` | the agent that `nimble token` and the package seal ask when no key of this machine opens a token; the agent that `nimble agent` passes ssh requests to |
| `NIMBLESEC_FARM` | the farm configuration of `nimblesec`; the dotfiles set it to the farm's clone when `nimble.yaml` has `nimblesecFarm` and it is not set already |
| `NO_COLOR` | output without colors |
| `TERM=dumb` | no spinner on waiting steps |

### Files nimble writes

| Path | Machine | Purpose |
|---|---|---|
| `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.bashrc`, `~/.profile` | all | managed dotfiles |
| links from `nimble.yaml` | all | config files linked from the repo |
| `~/.nimble/cache/host` | hosts | this machine's name in `hosts/` (from `--as`) |
| `~/.nimble/cache/ssh_config`, the include in `~/.ssh/config` | workstation | ssh config for the hosts |
| `~/.nimble/cache/ssh_config`, the include in `~/.ssh/config` | hosts with `reach` | ssh entries for the hosts it reaches (no keys) |
| `~/.nimble/cache/aliases.sh` | all | the `nimble` function, directory aliases, `<host>` alone runs `ssh <host>`; loaded by `~/.zshrc` and `~/.bashrc` |
| `~/.local/bin/<command>` (`gh`) | all, with a token's `command` and `env` labels | the command with its sealed token, for every caller |
| `~/Library/LaunchAgents/com.nimblescape.nimble.agent.plist`, `~/.nimble/cache/agent/` (socket, log) | Mac | `nimble agent`, run by launchd |
| `credential.https://<host>.helper` in `~/.gitconfig` | all, with a token's `git` label | git's password from the sealed token |
| `personal/aliases.yaml` | config repo | directory aliases (`nimble alias`) |
| `~/.ssh/id_ed25519_enclave_<label>.enclave`, `.pub` (during a handover also `.old.enclave`, `.old.pub`) | Mac | the daily key: sealed in the Secure Enclave, and its public key |
| `~/.ssh/id_mldsa87_p384_<label>.enclave`, `.pub` (during a handover also `.old.enclave`, `.old.pub`) | Mac | the `ssh-mldsa87-p384` key: ML-DSA-87 in the Secure Enclave, P-384 sealed there, and its public key |
| `~/.ssh/id_mldsa44_ed25519_<label>.enclave`, `.pub` (during a handover also `.old.enclave`, `.old.pub`) | Mac | the `ssh-mldsa44-ed25519` key: sealed in the Secure Enclave, and its public key |
| `~/.ssh/id_ecdsa_sk_rk_<label>`, `.pub` | Mac, until the handover from it ends | the handle of the old P-256 daily key of the Secure Enclave |
| `~/.nimble/cache/handover.yaml` | workstation | key renewals in progress: old key, deadline, hosts updated since |
| `tokens/<name>.yaml`, `keys/seal/<kind>/<name>.yaml` | config repo | sealed tokens, the keys they are sealed for (`nimble token`) |
| `~/.config/nimble/tokens/` | all | tokens of this machine only: in clear text (mode 600), or sealed with `--local` |
| `~/.nimble/cache/agent/agent.sock` | workstation | the socket of `nimble agent` |
| `~/.gitconfig` | all | created empty (with a comment) if missing |
| `/etc/shells` | when the login shell changes | the new shell is added |
| `~/.nimble/backup/<timestamp>/` | all | files nimble replaced |
| `~/.local/bin/nimble` | hosts (and installer copies) | nimble |
| `~/.local/bin/nimble-sudo-confirm` | hosts (and installer copies on Linux) | the program that confirms sudo, which harden copies to `/usr/local/lib/nimble` |
| `~/sdk/go<version>`, `~/.local/go` | with `go` | Go |
| `~/.nvm`, `~/.cargo`, `~/.rustup`, `~/.local/bin/uv`, `~/.local/bin/python3`, `~/.config/uv/.python-version` | with the languages | the language toolchains |
| `~/.local/bin/starship`, `~/.local/bin/task`, `~/.local/bin/limactl` (and Lima in `~/.local`) | Debian, with those tools | release binaries |
| `~/.local/bin/nimblesec`, `~/.nimble/cache/src/nimblesec`, `~/.nimble/cache/src/<name>` of `nimblesecFarm`, `~/.nimble/cache/zsh/_nimblesec`, `~/.local/share/bash-completion/completions/nimblesec` | with `nimblesec` | nimblesec, the clone it is built from, the clone of its farm (`nimblesecFarm`) and its completion scripts |
| `/etc/apt/keyrings/<name>.gpg`, `/etc/apt/sources.list.d/<name>.list` | Debian | vendor apt repositories |
| `/usr/local/bin/nimble-shell`, `/usr/local/bin/nimble-apt-guard`, `/etc/apt/apt.conf.d/50nimble-zsh-guard` | Debian with zsh | the zsh launcher and guard |
| `~/.ssh/authorized_keys` (managed block) | hosts | the trusted keys |
| `/etc/ssh/sshd_config.d/10-nimble.conf` | hosts | sshd hardening |
| `/etc/security/authorized_keys/<admin>.keys`, `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i` (originals kept as `.before-nimble`), `/etc/sudoers.d/10-nimble` | hosts | sudo with the hardware key |
| `/usr/local/lib/nimble/nimble-sudo-confirm` | hosts | the sudo confirmation, a root-owned copy of the program next to nimble |
| `/var/backups/nimble/` | hosts | sudoers files before NOPASSWD rules were commented out, root's removed `authorized_keys`, the admin's `authorized_keys` and `authorized_keys2` before keys that nimble doesn't manage were removed |
| `/etc/ssh/sshd_config.d/90-nimble-deny-claude.conf`, `/etc/systemd/system/claude-*.service`, `/home/claude/` | hosts with the Claude service | the Claude Code server |
