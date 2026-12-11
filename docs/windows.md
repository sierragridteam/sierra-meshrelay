# Running meshbridge on Windows

This runs a long-lived bridge as a Windows service on any Windows 10 or 11 PC (x64 or ARM) on the same network as a WiFi (or Ethernet) MeshCore companion node. USB nodes need serial support, which isn't built yet. WSL isn't needed or used.

## Quick install

From an elevated PowerShell (right-click PowerShell, **Run as administrator**):

```powershell
irm https://raw.githubusercontent.com/sierragridteam/sierra-meshrelay/main/scripts/install.ps1 | iex
```

This does steps 1–3 below in one go:
- downloads the latest release for this PC's CPU and checks its SHA-256 against the release's `SHA256SUMS`,
- installs `meshbridge.exe` to `C:\Program Files\SIERRA\meshbridge` and adds that folder to the system `PATH`,
- pairs with SIERRA (asking for your passphrase, or showing a pairing code),
- installs and starts the service.

Read the script first if you like ([scripts/install.ps1](../scripts/install.ps1)). Running it again upgrades the bridge: it stops the service, replaces the binary and starts it again. An already-paired bridge isn't paired again.

To pass options, run the script as a script block:

```powershell
$mb = [scriptblock]::Create((irm https://raw.githubusercontent.com/sierragridteam/sierra-meshrelay/main/scripts/install.ps1))
& $mb -Passphrase "maple river quartz otter"   # pre-approved; no prompts
& $mb -NodeHost 192.168.1.50                   # node on another subnet
& $mb -Version v0.6.0                          # a specific release
& $mb -NoService                               # pair, but don't install the service
```

### Over SSH

Windows' OpenSSH server gives an administrator an elevated session, so the install works over SSH with no UAC prompt. Its default shell is `cmd`, so start PowerShell for it:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/sierragridteam/sierra-meshrelay/main/scripts/install.ps1 | iex"
```

Connect with a terminal (`ssh` does this by default) so setup can ask for the passphrase, or pass `-Passphrase` and nobody needs to answer anything.

## 1. Download

Download `meshbridge_windows_amd64.zip` (or `meshbridge_windows_arm64.zip` on an ARM PC) from the [latest release](https://github.com/sierragridteam/sierra-meshrelay/releases/latest) and extract it. Checksums are in `SHA256SUMS` on the same release.

## 2. Pair with SIERRA

In an elevated PowerShell, in the extracted folder:

```powershell
.\meshbridge.exe setup
```

Setup scans this PC's network for a node on port 5000 and runs its identity check. If it finds more than one node, it asks which is yours. To point it at an address yourself, use `-host 192.168.1.50`.

It then asks for a passphrase from your SIERRA contact, or press Enter to get a pairing code to text them.

Once approved, setup writes `C:\ProgramData\SIERRA\meshbridge\meshbridge.toml`. That file holds the bridge's token, so setup first restricts the folder to SYSTEM and Administrators (ProgramData is otherwise readable by every user on the PC).

## 3. Install the service

```powershell
.\meshbridge.exe install
```

This copies the binary to `C:\Program Files\SIERRA\meshbridge\meshbridge.exe`, creates the `meshbridge` service ("SIERRA mesh bridge") and starts it.

- It starts automatically at boot (delayed start), with nobody logged in.
- It restarts after a crash or an error exit: 5 s, then 15 s, then every 60 s, with the count reset after a day.
- It runs as its own virtual account, `NT SERVICE\meshbridge`, not as SYSTEM. That account can change only the config folder, which `install` grants it.
- While it runs, it asks Windows not to sleep when idle (`host.keep_awake`, on by default). It doesn't keep the screen on, and choosing Sleep still sleeps.

## 4. Check on it

```powershell
meshbridge status                                                     # green / amber / red, node, last traffic, pause state
Get-Content -Wait C:\ProgramData\SIERRA\meshbridge\meshbridge.log     # logs (never frame payloads)
Get-Service meshbridge
powercfg /requests                                                    # lists the bridge's keep-awake request
```

`status` needs an elevated PowerShell, because it reads the control secret in the config folder. The log is capped at 5 MB, with the previous one kept as `meshbridge.log.1`.

The bridge sends its recent log lines (never message content, and with secrets redacted) to the relay, where SIERRA admins can read them to help if something goes wrong. To turn that off, set `send_logs = false` under `[host]` in the config and restart the service.

When SIERRA asks for it, the bridge also reports which packets the node's radio hears: for each one an identifier, its type, how many hops it took, the path, and the signal strength, and each node's advert whole, as received: its public announcement of itself, which holds its key, a timestamp, its signature, its name and, if the node gives one, its position, and which the node sends unencrypted to every radio in range. SIERRA uses this to measure how well messages get through the mesh. The bridge reduces every other packet to that record on this computer. For a direct message the record says neither who sent it nor who it is for. `meshbridge status` says when this is on. To turn it off, set `share_heard = false` under `[host]` in the config and restart the service.

Those reports can also carry messages on public channels, exactly as they were sent (the sender's name, the text and the message's timestamp, as the raw bytes of the message), and only those: the built-in `Public` channel, which anyone with a radio can read, and hashtag channels such as `#fire`, which anyone who knows or can guess the channel's name can read. SIERRA chooses the channels, and `meshbridge status` lists every name it asked for. If a hashtag channel you use as a private one is on that list, it isn't private, and its messages are being reported. The bridge reads the messages on this computer. In these reports the content of everything else never leaves it: not private channels, not direct messages. (While a SIERRA client is using the node, that client gets what the node sends it, as before.) To turn this off and keep the rest of the report, set `share_messages = false` under `[host]` and restart the service.

## Pausing

```powershell
meshbridge pause 1h          # or: tomorrow (08:00), until-resumed
meshbridge resume
meshbridge reconnect         # after restarting the node: look for it now, not at the next retry
```

Pausing frees the node's single connection, so you can use your own MeshCore app. See [linux.md](linux.md#pausing) for how pauses behave.

## Sharing a repeater

```powershell
meshbridge repeater add       # lists the repeaters your node has heard, by name; type a number, or part of a name to narrow the list
meshbridge repeater add ridge # only the ones whose name contains "ridge"
meshbridge repeater list
meshbridge repeater remove "Ridge RPT"
```

SIERRA then logs in to the repeater over the mesh to read its status (battery, airtime, packet counts) for the Grid. Any SIERRA gateway in range may be used, not only yours. SIERRA asks for the admin password; a read-only or guest password is accepted too, and can only read status. The relay checks the password by logging in before it stores it (encrypted). Removing a repeater deletes its password from SIERRA.

## Changing the node

To use a different node (a replacement, or the same one reflashed with a new identity), put it on this network and run, from an elevated PowerShell:

```powershell
meshbridge change-node                    # finds the nodes on this network and asks which one
meshbridge change-node -host 192.168.1.60 # or name its address
```

It tells SIERRA, saves the new node in the config and restarts the service; the gateway keeps its name and shared repeaters. See [linux.md](linux.md#changing-the-node) for details.

## Upgrading

Bridges update themselves (v0.7.0 and later): when SIERRA rolls out a release, the service downloads it, checks its signature against the release key built into meshbridge, and once nobody is using the node marks it ready. A scheduled task, `SIERRA\meshbridge update`, runs every 5 minutes as SYSTEM, and installs a ready update: it stops the service, swaps the binary and starts it again. The log shows each step. To turn it off, set `auto_update = false` under `[host]` in the config.

The task runs on battery power too, and catches up after the computer sleeps. Bridges installed before v0.13.0 have a task that Windows skips while the computer is on battery; a bridge replaces it within 5 minutes of starting v0.13.0. When the bridge next starts it reports how the install went to the relay, so admins see it in `meshbridge admin logs`. If an update waits more than 15 minutes, the bridge warns there too. To install a ready update yourself, run from an elevated PowerShell:

```powershell
meshbridge apply-update
```

To upgrade by hand, run the installer again. Or download the new release and run `.\meshbridge.exe install` from it, which stops the service, replaces the binary and starts it.

## Removing

```powershell
meshbridge uninstall                                     # stops and removes the service; keeps the config
Remove-Item -Recurse C:\ProgramData\SIERRA\meshbridge    # only if this PC is leaving SIERRA (ask your contact to remove the gateway)
Remove-Item -Recurse "C:\Program Files\SIERRA\meshbridge"
```

## Troubleshooting

See [linux.md](linux.md#troubleshooting) for what each status means. On Windows also:

| You see | Do |
|---|---|
| "Run this from an elevated PowerShell" | Right-click PowerShell, Run as administrator. Over SSH, log in as an administrator. |
| `install`: "the service started but stopped again" | Read `meshbridge.log` in the config folder; the last line says why. |
| SmartScreen or Defender blocks `meshbridge.exe` | The binary isn't code-signed yet. The installer checks its SHA-256 against the release. |
| The bridge goes offline overnight | The PC is sleeping anyway (a laptop on battery, or a power plan that ignores requests). Check `powercfg /requests`, or set the plan's sleep to Never. |
