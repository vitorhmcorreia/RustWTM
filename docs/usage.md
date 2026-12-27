# GUI, CLI and service usage

## GUI

Start **RustWTM** from the Start Menu. Right-click a process for actions.
The badge in the top-right corner shows whether the GUI is connected to the
service; run it as administrator to send commands through the service.

## CLI

```text
wtm list --sort mem -n 20          one-shot listing
wtm list --json                    the same as JSON (also `info`, `ports`)
wtm sensors --json                local read-only hardware readings
wtm cores                         logical processors and relative P/E tiers
wtm affinity 1234 --ecores         use the regular efficient tier
wtm power show                    shared Windows frequency policy (read-only)
wtm top                            live view (c/m/d/p/n to sort, q to quit)
wtm info chrome                    details of every chrome.exe
wtm kill 1234 --tree               end a process and its descendants
wtm suspend notepad / wtm resume notepad
wtm trim chrome                    trim the working sets of chrome.exe processes
wtm dump 1234                      full memory dump file, for debugging
wtm priority 1234 below-normal
wtm affinity 1234 0-3,6
wtm eco 1234 on
wtm limit 1234 --cpu 10 --memory 2G   hard caps (Ctrl+C lifts them)
wtm history --hours 24             long-term per-app usage and findings
wtm app-limit set node.exe --cores 2 --memory 8G   persistent app budget
wtm app-limit list                 configured app limits and their usage
wtm ports --known                  listening ports of dev tools and servers
wtm free-port 3000 --yes           end whatever keeps port 3000 busy
wtm config show                    the service's configuration
wtm config check my.toml           validate a file
wtm config apply my.toml           validate and apply it (elevated)
wtm mcp [--allow-control]          MCP server for AI assistants (stdio)
wtm ai setup --provider anthropic  choose an AI provider (and agree to send facts)
wtm ai key                         store its API key (typed hidden, or piped)
wtm ai models / wtm ai test        list models, check the key
wtm ai explain chrome              what is it, is it safe, should I end it?
wtm ai advise "why is my fan loud?"   advice about the whole PC
wtm ai explain 1234 --dry-run      print what would be sent, send nothing
wtm ai setup --provider anthropic --lookups off   answer only from the facts sent
```

`wtm ai` and the window share `%APPDATA%\RustWTM\ai.toml`. Providers:
`anthropic`, `openai`, `gemini`, `openrouter`, `groq`, `deepseek`, `mistral`,
`xai`, `ollama`, `lmstudio` and `custom` (any OpenAI-compatible `--base-url`).
The key can also come from `RUSTWTM_AI_KEY` or the provider's own variable
(`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, …). Requests go from
your session with your key, never from the service; keys travel only over
HTTPS (or to this PC), and redirects are refused so a key never reaches
another host.

To let an MCP client use it, add RustWTM to its server list, e.g. in Claude
Desktop's `claude_desktop_config.json`:

```json
{ "mcpServers": { "rustwtm": { "command": "C:\\Program Files\\RustWTM\\wtm.exe", "args": ["mcp"] } } }
```

or with Claude Code: `claude mcp add rustwtm -- "C:\Program Files\RustWTM\wtm.exe" mcp`.
Tools: `system_overview`, `list_processes`, `process_details`,
`process_report` (usage, path, signature, parent and children, hosted services,
ports, startup entries in one call), `process_tree`, `process_modules`,
`why_not_responding`, `why_wont_it_end`, `network_connections`, `services`,
`startup_items`, `app_history`, `drives`, `recent_events`; prompts
`explain_process`, `diagnose_slowdown` and `security_review`; with
`--allow-control` also `end_process`, `suspend_process`,
`resume_process`, `set_priority` and `efficiency_mode`, which require the
`create_time` that `list_processes` reports, so a PID reused meanwhile is
refused.

Targets are PIDs or image names (`.exe` optional, case-insensitive).

### Linux

`wtm list`, `top`, `info`, `ports`, `kill`, `suspend`, `resume`, `free-port`,
`priority` and `affinity` also run on Linux, and `limit` with
[the service](#the-service-on-linux); the other commands and the app exist on
Windows alone.

```sh
cargo build --locked --release -p wtm-cli
target/release/wtm top
```

The columns keep their Windows meaning as far as Linux has it:

| Shown | On Linux |
|---|---|
| CPU% | Share of the whole machine, as on Windows: `top`'s figure divided by the processor count |
| MEMORY | Resident memory no file backs (`RssAnon`); `info` also shows the full resident size |
| HANDLES | Open files; before Linux 6.2 other users' processes need root and show `-` without it |
| DISK/s | What the process read from and wrote to storage; other users' processes need root and show `-` without it |
| Disk totals | The physical disks' own counters, so complete without root; `n/a` where none is visible |
| Network | Physical adapters; bridges and tunnels count only where there is nothing else. `link_speed` in JSON is `null` where the driver does not tell it, as for Wi-Fi |
| GPU, network per process | Not measured yet: `n/a` or `-`, and `null` in JSON |

`wtm ports` lists every TCP port of the host, and UDP ones with `--udp`. The
program behind another user's port is known only to root (`?` otherwise), and
ports inside containers are listed only where the host publishes them. CLIENTS
shows `-` where the host cannot tell: Docker passes connections straight into
the container. A port that systemd opened for a service shows the service once
it runs, and `systemd` until then.

Programs carry the name the kernel has for them, as in `ps`, but in full where
`ps` cuts it after 15 characters (`systemd-resolved`); Node.js programs may
show as `MainThread`. `wtm kill MainThread` therefore ends all of those:
name them by PID.

The commands that act on processes:

| Command | On Linux |
|---|---|
| `kill` | Asks the process to end (SIGTERM), so it can save and clean up, and waits up to 5 seconds. One that still runs is reported, not forced. `--force` ends it at once (SIGKILL), `--tree` takes everything it started along, except what a refused or another user's process started. A suspended process is resumed so that it can answer |
| `suspend`, `resume` | SIGSTOP and SIGCONT; one `resume` is enough however often a process was suspended |
| `free-port` | Asks the owner to end as `kill` does and looks again half a second later: `wtm` says so when a service that systemd started anew holds the port. One that takes longer to come back goes unnoticed |
| `priority` | Sets the nice value of every thread: `idle` 19, `below-normal` 10, `normal` 0, `above-normal` -5, `high` -10. There is no `realtime`: it can freeze the machine |
| `affinity` | Shows or sets the processors the program may use, such as `0-3,6`; `0-1023` gives it back all it may have |

They need Linux 5.3 or later. Without root they reach your own processes only,
and a priority you lowered can usually be raised again only by root; `wtm`
says so when it applies. A priority counts among the programs of the same
systemd unit or session, less so against the rest of the machine.

Refused, even as root: PID 1, kernel threads, `wtm` itself and everything it
runs inside (your shell, terminal or SSH session), systemd, logind, journald,
udevd, D-Bus, the SSH server, the display server or compositor and the login
screen. From systemd on, that list goes by name, so a program of the same name
in a container is refused too. `resume` works on all of them. `free-port` also
leaves `docker-proxy` alone: stop the container instead.

### The service on Linux

It runs the [governor and the rules](configuration.md) and holds CPU caps. It
needs systemd 251 or later, control groups v2 and root. There is no package yet:

```sh
cargo build --locked --release -p wtm-service -p wtm-cli
sudo install target/release/wtm-service target/release/wtm /usr/local/bin/
sudo install -m 644 installer/linux/rustwtm.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rustwtm
journalctl -u rustwtm -f        # what it does, or would do
```

The first start writes `/etc/rustwtm/config.toml`. **It is a dry run**: the
service only logs what it would do until you set `dry_run = false`. It reads
the file again when it changes; `wtm-service check` tells whether it is valid.
A mistake keeps the previous settings, or a dry run at the start.

```sh
sudo wtm limit ffmpeg --cpu 25  # of the whole machine, as on Windows
sudo wtm limit ffmpeg --off
sudo wtm limit --list           # everything the service holds back
```

- `wtm limit` acts in a dry run too. A name caps every process of that name,
  each on its own; what a process starts from then on shares its cap.
- A cap lasts until you lift it, the process ends or the service stops.
- The capped process stays in its systemd unit: the unit's own limits, and
  stopping it, work as before. systemd drops the cap when it reloads or
  changes a unit; the service puts it back within a second or so and logs it.
- Refused: PID 1, kernel threads and the core services listed above, programs
  in containers, units that manage control groups themselves (`Delegate=`) and
  a process that shares another one's cap. Your own shell is not refused.
- The governor lowers the priority of what overloads the machine, then caps it
  at half and at a quarter of what it used. It never raises a program that
  runs at a low priority already, and gives every thread its own back. What a
  program started while it was lowered keeps the low priority.
- It does not know which app you are using, so it may slow that one down too:
  name such programs in `exempt`.
- A rule's `kill` asks the program to end, as `wtm kill` does. One still
  running after 5 seconds is logged, not forced.
- After a crash of the service its caps are lifted at once. A priority it had
  lowered stays, and so does a program it had suspended (`wtm resume`).
- The CPU controller stays switched on in the slices a capped program was in,
  as after `CPUWeight=`: units there share a busy machine unit by unit.

Not there yet, and an error in the configuration: `protect_foreground`, memory
caps, app limits, efficiency mode, I/O priorities, history, notifications,
core placement, game mode and program blocking. Only root may ask the service.

To remove it: `sudo systemctl disable --now rustwtm`, then delete the four
files: the two programs, the unit and `/etc/rustwtm/config.toml`.

## Service

```text
wtm-service install | uninstall | start | stop
wtm-service cleanup                remove RustWTM's program blocks and firewall rules
wtm-service console --data-dir .\data    run the engine in the foreground
```

The service runs as SYSTEM, so `install` refuses a folder that others than
administrators can change (or that a folder above lets them move): install
from Program Files with the [MSI or reviewed install script](installation.md). To install a development
build from its build folder, set `RUSTWTM_ALLOW_ANY_INSTALL_DIR=1` first, on
a development machine only.
