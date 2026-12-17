# SIERRA Mesh Relay — Wire Protocol v1

*The canonical spec. The relay, the bridge, and client libraries all implement this. It lives in [sierragridteam/sierra-meshrelay](https://github.com/sierragridteam/sierra-meshrelay) alongside the relay, the bridge and the Go types (package `meshproto`); other repos link here instead of keeping a copy. Change the spec, the types and both implementations in the same pull request.*

## Implementations

| Component | Language | Repo | Role |
|---|---|---|---|
| **Relay** | Go | `dpup/sierra-meshrelay` (`relay/`), deployed by `sierragridteam/sierra-data` | Accepts bridges and clients, leases, pairing, admin API |
| **meshbridge** | Go | `dpup/sierra-meshrelay` (`cmd/meshbridge`) | Bridge daemon at host sites. Also `meshbridge connect`, a localhost TCP shim for TCP-only clients (official MeshCore app, meshcore-cli). |
| **meshproto** | Go | `dpup/sierra-meshrelay` (`meshproto/`) | Message types, close codes, error codes and constants. Used by both the relay and meshbridge, and tested against this spec's examples so they can't drift. |
| **meshcore-ts relay transport** | TypeScript | `dpup/meshcore-ts` | `MeshCoreClient.relay(…)`: a native client of this protocol, so any meshcore-ts app can use a gateway with no shim |
| **meshcore-mcp** | TypeScript | `dpup/meshcore-mcp` | Uses the meshcore-ts relay transport, so Elmer and other MCP clients can work any gateway remotely |
| **meshcore-sim** | TypeScript | `@dpup/meshcore-sim` | Simulated companion node for testing bridges and clients without hardware |

Why this split:
- **Bridges and the relay are Go.** The bridge only frames bytes and does one identity check, so it doesn't need a MeshCore client library. It needs static binaries for every OS, a pure-Go serial library, and native service management, and sharing a module with the relay keeps the protocol from drifting.
- **Clients are TypeScript.** They need the full companion protocol, which meshcore-ts already provides.

## Implementation status (Nov 5, 2026)

| Area | Relay | meshbridge | meshcore-ts |
|---|---|---|---|
| Bridge and client WebSockets, leases, errors, close codes | Done | Bridge side done (M1: TCP node link) | n/a |
| Pairing (device code) | Done (admin API; no approval page yet) | Done (`meshbridge setup`) | n/a |
| Passphrase invites | Done | Done | n/a |
| `paused` | Done | Done (`meshbridge pause`/`resume`, local control API) | n/a |
| Shared repeaters (`gateway/repeaters`) | Done | Done (`meshbridge repeater`) | n/a |
| Bridge logs (`log`) | Done | Done (`host.send_logs`) | n/a |
| Restart (`restart`) | Done (`POST /gateways/{name}/restart`) | Done (installed service only) | n/a |
| Updates (`update_available`) | Done (`PUT /bridge-update`) | Done (signed releases; `host.auto_update`) | n/a |
| Listening with no client attached (`listen`, `heard`) | Done (`Config.Listen`, `Listener`) | Done (`host.share_heard`) | n/a |
| Public channel messages and advert senders in `heard` (`heard_channels`) | Done (`Config.HeardChannels`) | Done (`host.share_messages`) | n/a |
| Leave, diagnostics bundle | Not yet built | Not started | n/a |
| Client tickets (browser auth) | Not yet built | n/a | Not started |
| Client relay transport | n/a | `connect` shim done | Not started |
| Shared Go types (`meshproto`) | Uses them | Uses them | n/a |

Update this table as things land.

## Overview

Three parties:

- **Node**: a stock MeshCore companion radio (upstream firmware ≥ 1.18). Speaks the MeshCore companion protocol over USB serial or TCP port 5000.
- **Bridge**: software at a host's house. Holds the one connection to the node and dials *out* to the relay.
- **Relay**: runs at `data.sierragridteam.org`. Accepts bridges, and lets authenticated clients talk to a node through its bridge.

```
 node <--serial/TCP--> bridge ==WSS (bridge dials out)==> relay <==WSS== client
```

Nothing ever connects in to a host's house. Nothing on the relay gives unauthenticated access to a node.

## Endpoints

| Path | Used by | Subprotocol |
|---|---|---|
| `wss://data.sierragridteam.org/mesh/relay/<gateway>/dial` | Bridge | `sierra-mesh-bridge.v1` |
| `wss://data.sierragridteam.org/mesh/relay/<gateway>` | Client | `sierra-mesh-client.v1` |
| `https://data.sierragridteam.org/mesh/relay/api/pair/...` | Unpaired bridge | n/a (HTTP, see Pairing) |
| `https://data.sierragridteam.org/mesh/relay/api/gateway/...` | Paired bridge | n/a (HTTP, see Bridge self-service) |
| `https://data.sierragridteam.org/mesh/relay/api/tickets` | Browser-client backends | n/a (HTTP, see Client tickets) |
| `https://data.sierragridteam.org/mesh/relay/api/...` | Admin tools | n/a (see relay spec) |

`<gateway>` is a lowercase name, `[a-z0-9-]{3,40}`, e.g. `avery-ridge`.

## Authentication

- Both bridge and client send `Authorization: Bearer <token>` on the WebSocket upgrade request.
- Bridge tokens are per gateway. The relay rejects a bridge whose token doesn't belong to `<gateway>`.
- Client tokens are per person or per device. They carry a role, `admin` or `host` (see docs/relay.md "Roles"). A host token opens one gateway.
- Tokens are opaque: 32 random bytes, base64url, prefixed `smb_` (bridge), `smc_` (admin client) or `smh_` (host client) so they're recognizable if leaked.
- The relay rejects the upgrade with HTTP 401 for a bad token, 404 for an unknown gateway, and 426 for an unsupported subprotocol.

### Client tickets (for browsers)

Browsers can't set an `Authorization` header on a WebSocket. Browser clients use a short-lived ticket instead. Never put a long-lived token in a URL, because URLs end up in logs and browser history.

1. With the client token, `POST https://data.sierragridteam.org/mesh/relay/api/tickets` `{ "gateway": "avery-ridge" }` → `{ "ticket": "smt_…", "expires_in": 60 }`.
   - The browser app gets the ticket from its own backend, which holds the client token. A browser should never hold an `smc_` token itself.
2. Connect to `wss://data.sierragridteam.org/mesh/relay/avery-ridge?ticket=smt_…` with subprotocol `sierra-mesh-client.v1`.

Ticket rules:
- Single use, valid for 60 s.
- Bound to one gateway and to the issuing client's identity and role.
- Using it consumes it. A reused or expired ticket gets HTTP 401.
- The relay must strip `ticket` from any URL it logs.

Non-browser clients (meshcore-ts on Node, meshbridge, agents) keep using the `Authorization` header.

## Frames

Each WebSocket message is one of two kinds:

- **Binary message** = exactly one MeshCore companion protocol frame *payload*, without the serial/TCP header.
  - On the node link, companion frames are wrapped as `[0x3c][len_lo][len_hi][payload]` toward the node and `[0x3e][len_lo][len_hi][payload]` from the node. The bridge strips the header when reading from the node and adds it when writing to the node.
  - Direction is implied by who sent the message, so no header is needed on the WebSocket.
  - Max payload: 512 bytes. Anything larger is a protocol error. (Current firmware max frame is 176; this leaves headroom.)
  - Verified against MeshCore v1.18.0: `ArduinoSerialInterface.cpp` (`checkRecvFrame` / `writeFrame`) and `SerialWifiInterface.cpp` both use `'<'` (0x3c) toward the node and `'>'` (0x3e) from it, each followed by a 2-byte little-endian length. `MAX_FRAME_SIZE` is 176 (`src/helpers/BaseSerialInterface.h`); the firmware drops oversized outgoing frames and truncates oversized incoming ones.
- **Text message** = one JSON control object with a `type` field. Unknown `type` values are ignored (forward compatibility).

The relay forwards binary messages between the bridge and the client holding the lease, unchanged. It doesn't parse them, except where the relay spec says otherwise, and except for the node command policy below.

**Node command policy.** Companion firmware trusts whoever holds the companion link as the node's owner, sitting next to it. A lease holder isn't, so a few frames are refused for every lease, admins and the node's owner included (package `nodepolicy`):

| Direction | Frame | Why |
|---|---|---|
| to node | `CMD_EXPORT_PRIVATE_KEY` (23) | returns the node's private key |
| to node | `CMD_IMPORT_PRIVATE_KEY` (24) | replaces the node's identity |
| to node | `CMD_FACTORY_RESET` (51) | wipes the node |
| to node | `CMD_RUN_CLI_COMMAND` (66) with `get wifi.pwd` | returns the WiFi password (usually the host's home network). Matched after the firmware's own normalization (leading spaces, an `xx\|` prefix) and more loosely (case, whitespace, trailing text). |
| to node | `CMD_ADD_UPDATE_CONTACT` (9) setting contact flag `0x10` | would let that contact run the node's CLI over the radio, past the bridge |
| to node | wadamesh `ota ...`: `CMD_SEND_RAW_DATA` (25) with an empty path, or `CMD_SEND_TXT_MSG` (2) to the `MESHCM` pseudo-contact | an HTTP firmware update, which wadamesh accepts from a WiFi TCP session; new firmware could read out every secret above |
| from node | `RESP_CODE_PRIVATE_KEY` (14) | second layer: dropped |

A refused command never reaches the node. The lease holder gets `RESP_CODE_DISABLED` (15), the firmware's own "not available" reply, and the lease continues. The bridge enforces this on the host's machine, and the relay enforces it again, so an older bridge or a relay mistake doesn't let these through. Both count and log each refusal by reason, never its contents. Everything else passes, including commands neither side knows. Known gaps, by decision (2026-11-11):

- The CLI rule matches one command. A firmware fork could add another way to read a secret.
- Signing (`CMD_SIGN_START`/`DATA`/`FINISH`, 33–35) passes: the key stays on the node, but a lease holder can have the node sign data while the lease lasts.
- Commands that can strand or lock out the owner pass: `set pin`, `set wifi.*`, and wadamesh's `tcp off`/`ble off`. None of them reveals a secret.
- wadamesh's on-device backup export holds the private key and WiFi password, but only the device's own screen can start it.

**Rate limit.** The relay throttles each connection to about 50 messages/s (burst 100). Throttling is backpressure: the relay reads more slowly. It does not drop frames or disconnect, so a node that sends its whole contact list at once is slowed down, not cut off.

## Bridge ↔ relay control messages

### `hello` (bridge → relay, first message, required)

```json
{
  "type": "hello",
  "protocol": 1,
  "gateway": "avery-ridge",
  "agent": { "name": "meshbridge", "version": "0.3.1", "os": "linux", "arch": "arm64" },
  "link": { "kind": "serial", "detail": "/dev/ttyACM0" },
  "node": { "state": "connected", "pubkey": "a1b2…64 hex", "name": "SIERRA-GW-avery-ridge", "fw": "1.18.0", "model": "Heltec V4" },
  "listen": ["pushes", "heard", "messages"]
}
```

- `link.kind`: `serial` or `tcp`. `detail` is informational (port name or `host:port`).
- `node.state` is one of:
  - `connected`
  - `disconnected`
  - `mismatch`: the node's pubkey doesn't match the bridge's configured `expected_pubkey`.
  - `paused`: the host paused sharing, and the bridge has released the node. Include `"until": "<RFC 3339 time>"`.
- When `node.state` isn't `connected`, `pubkey`, `name`, `fw`, and `model` may be omitted.
- `listen` (optional) is what the bridge can pass along while no client is attached. See Listening below.
- The relay closes the socket with 4003 if `hello` doesn't arrive within 10 seconds.

### `welcome` (relay → bridge)

```json
{ "type": "welcome", "session": "s_7f3c…", "ping_interval_s": 25, "server_time": "2026-11-03T22:51:00Z",
  "listen": ["heard", "pushes"], "heard_channels": ["Public", "#fire"] }
```

The bridge must not send binary messages before `welcome`. `listen` (optional) is what the relay wants of `hello.listen`. `heard_channels` (optional) names the public channels whose messages the relay wants in `heard` records. See Listening below.

### `node_status` (bridge → relay, on any change)

```json
{ "type": "node_status", "state": "disconnected", "error": "serial port closed" }
```

Same `state` values and node fields as `hello.node`. Send it when the node link drops, reconnects, or fails the pubkey check, and when the host pauses or resumes sharing.

```json
{ "type": "node_status", "state": "paused", "until": "2026-11-04T01:30:00Z" }
```

When it receives `paused`:
- The bridge has already closed its node link.
- The relay ends any active lease with `lease_ending` (reason `host_paused`, `in_s: 0`).
- New clients get the "gateway unavailable" treatment with code `node_paused`, which follows the existing `node_<state>` pattern.
- The relay shows the gateway as intentionally unavailable, not failed.
- Leases resume when the bridge reports `connected`.

Pausing is the host's right. The relay never overrides it.

### `stats` (bridge → relay, every 60 s)

```json
{ "type": "stats", "uptime_s": 86400, "node_link_reconnects": 2, "frames_to_node": 1204, "frames_from_node": 3388, "relay_reconnects": 1 }
```

Counters run from bridge start. `frames_from_node` counts every frame read from the node after the identity check, including those dropped because no client was attached. `frames_to_node` counts frames written to the node.

### `attach` / `detach` (relay → bridge)

```json
{ "type": "attach", "lease": "l_91ad…", "client": "elmer" }
{ "type": "detach", "lease": "l_91ad…" }
```

Informational: tells the bridge a client started or stopped using the node. The bridge logs these. If no client is attached, the bridge drops frames that arrive from the node, except for its own identity check and for what it was asked to listen for (below).

### Listening: `hello.listen`, `welcome.listen`, `heard`

A node's radio hears the mesh all the time, and some answers arrive when nobody asked just then (a repeater's telemetry push). A bridge can pass two things along while no client is attached:

- `hello.listen` is what the bridge offers. `welcome.listen` is what the relay wants of that. The bridge does only what both name. Either side may omit the field: then nothing is passed along, as before this existed. Unknown names are ignored.
- **`pushes`**: while no client is attached, the bridge forwards binary messages whose companion code is `PUSH_CODE_BINARY_RESPONSE` (`0x8C`), and nothing else. With a client attached every frame goes to it as always; the relay copies the `0x8C` ones to its listener.
- **`heard`**: the bridge reduces each `PUSH_CODE_LOG_RX_DATA` (`0x88`) frame to a record, on the host's machine, and sends records in `heard` messages, whether or not a client is attached. The frame itself is never forwarded for this. A host turns it off with `host.share_heard = false`; the bridge then doesn't offer it.
- **`messages`** (in `hello.listen` only): the bridge will also read the text messages of public channels into its `heard` records. The relay answers with `welcome.heard_channels`, not in `welcome.listen`. A host turns it off with `host.share_messages = false`; the bridge then doesn't offer it, and ignores `heard_channels`. See "Public channel messages" below.

```json
{ "type": "heard", "boot": "5f1c09a2d47be310", "seq": 412, "node": "a1b2…64 hex",
  "from": 1765400000000, "to": 1765400005000, "now": 1765400005010, "lost": 2,
  "packets": [ { "t": 1765400001200, "hash": "6caca94c6595976e", "route": 1, "kind": 5, "hops": 2,
                 "hash_size": 1, "path": "aabb", "snr": -4.5, "rssi": -97, "channel": "a1" },
               { "t": 1765400001900, "hash": "e802f15171aff2c1", "route": 1, "kind": 5, "hops": 2,
                 "hash_size": 1, "path": "aabb", "snr": -4.5, "rssi": -97, "channel": "1a",
                 "message": { "channel": "#fire", "plain": "JN45aQBSaWRnZSAyOiBzbW9rZSBzZWVuIHRvIHRoZSBub3J0aA==",
                              "sender": "Ridge 2", "text": "smoke seen to the north",
                              "sent_at": "2025-12-10T20:55:00Z" } },
               { "t": 1765400002400, "hash": "8f007a599b2c48e7", "route": 1, "kind": 4, "hops": 0,
                 "snr": 5, "rssi": -60,
                 "sender": "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
                 "advert": "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0izA3TlpJ3azBf7tomcAZo/lDEaPM9OXDMaGD7PUzAHXGSghp1AwOmO7M/G+TpL4Ei3EEAt10EELuLyLaOAu3xNo6nscCoFU" } ] }
{ "type": "heard_ack", "seq": 412 }
```

| Field | Meaning |
|---|---|
| `boot`, `seq` | `boot` names one run of the bridge; `seq` counts its heard messages from 1. The relay answers every heard message it can read with `heard_ack` carrying its `seq`. |
| `node` | The pubkey of the node that heard: the one connected over the stretch. It may be gone, or replaced, by the time the message is sent. |
| `from`, `to` | The stretch of listening this message covers, Unix ms by the bridge's clock. Messages of one stretch follow each other without a gap (`from` equals the last `to`). A stretch is one unbroken link to one node: it ends when the link drops or the host pauses. |
| `now` | When the bridge sent the message. The relay uses it to correct a wrong bridge clock. |
| `lost` | Packets received in the stretch so far that are in no message: the bridge had no room to keep them. Omitted when none. |
| `t` | When the bridge read the packet from the node. |
| `hash` | The firmware's packet hash, 16 hex characters: the first 8 bytes of SHA-256 over the payload type and payload (for a trace, the path length too). The same for every copy of a packet. |
| `route`, `kind` | The packet header's route type (0 to 3) and payload type. |
| `hops`, `hash_size`, `path` | The path as received: hop count, bytes per hop, and the hops in hex. `scoped` is true when the packet carried transport codes. |
| `snr`, `rssi` | dB and dBm at this radio. |
| `channel` | For a channel packet (kinds 5 and 6), its 1-byte channel hash. |
| `advert`, `sender` | For an advert (kind 4) whose signature holds: `advert` is the advert's whole payload as received, in base64: the node's key, its timestamp, the signature and the app data (the node's name and, if it gives one, its position), 100 to 132 bytes. `sender` is the public key it announces, 64 hex characters, read from it. Absent on every other record. `advert` with `hash` proves `sender`: see "Advert senders". |
| `message` | For a text message on a public channel the relay asked for. `channel` is the name as asked. `plain`, in base64, is the message's raw bytes as they were on the air, decrypted: a 4-byte timestamp, a type byte, then `<sender>: <text>` exactly as sent, up to, and without, its first NUL. Nothing is cleaned out of `plain`: it holds any control or format characters the sender put in. With `channel` and `hash` it proves the message: see "Public channel messages". `sender`, `text` and `sent_at` (RFC 3339) are read from `plain` and cleaned, for convenience. **A receiver that reads `plain` itself must clean it the same way before showing it** (remove Unicode Cc and Cf; turn tab, CR, LF, Zl and Zp into a space), or call `meshproto.VerifyHeardMessage`, which checks `plain` and returns the cleaned fields. Absent on every other record. |

Rules:
- **A record holds nothing of the payload but what is public.** That is an advert (`advert`, `sender`) and a public channel message (`message`), both described below, and both carried in a form the receiver can check against `hash`. Everything else stays on the host's machine: no ciphertext, no text of a private channel or of a direct message, and for a direct message neither the source nor the destination hash. Verified against MeshCore v1.19.0 `Packet.cpp` (`writeTo`, `calculatePacketHash`) and `docs/packet_format.md`.
- A message carries at most 24 records, and fewer when they hold messages or adverts, so that it stays under the 8 KiB limit: the bridge fills it by size (a record with a message is up to about 1.7 KB, one with an advert up to about 0.7 KB). The bridge sends what it has every 5 s, and a message with no records once a minute, so that a quiet radio isn't mistaken for a bridge that wasn't listening. **Time no message covers is time the bridge wasn't listening**, and must be read as unknown, never as "heard nothing".
- **Acknowledged, one at a time.** The bridge sends one heard message and waits for its `heard_ack` before the next; a write that succeeded isn't delivery. Until it is acknowledged the bridge sends the same message again, unchanged but for `now` (and for a `message` of a channel the relay has since stopped asking for, which is taken out): every 45 s on the session, and at the first send of the next. A bridge must not send a later `seq` while an earlier one is unacknowledged: the relay takes them in order and treats a lower `seq` than it has taken as a repeat. The relay takes a `seq` it has already taken from that `boot` by acknowledging it again and nothing more, so a message is handed on once while the relay runs. A relay restart forgets what it took, so whoever stores the records must tolerate a repeat, keyed by `node`, `boot`, `seq` and the record's place in `packets` as sent (not by its time, which the relay estimates anew).
- The relay acknowledges a message it can't use as well (wrong node, times that don't hold together): it would be no more usable sent again. It does not acknowledge one it has nobody to hand to; the bridge keeps that.
- **The bridge's clock for these never steps back.** It is the wall clock when the bridge started plus the time it has run, and every `t`, `from`, `to` and `now` is read from it in order, so `from` ≤ `t` ≤ `to` ≤ `now` always holds. It can be wrong by any amount; the relay corrects it from `now`.
- **Sleep ends a stretch.** The time a computer has run doesn't count the time it slept. The bridge reads its clock every 5 s; when the wall clock has gained more than 5 s on it since the last reading, the bridge takes it that the computer slept: the stretch ends at that last reading, the clock moves up by the gain, and a new stretch starts. A wall clock set forward looks the same and is treated the same; records stamped before it keep times as wrong as the clock was. A wall clock set back changes nothing.
- While the relay is unreachable the bridge keeps up to 4,096 records and 64 stretches in memory and sends them when it returns. A bridge restart loses them.
- The bridge keeps nothing until a relay has asked, and forgets what it kept when a relay stops asking.
- The relay accepts `heard` only on a session it asked, and only for the gateway's pinned node (`node`), whether or not that node is still connected.

#### Advert senders

An advert (`kind` 4) is how a node announces itself: it is sent in the clear to every radio in range. Its payload is the node's 32-byte public key, a 4-byte timestamp, a 64-byte Ed25519 signature over key, timestamp and app data, then up to 32 bytes of app data (MeshCore `companion-v1.19.0`, `Mesh::createAdvert`).

The bridge reports an advert when its payload is 100 to 132 bytes (the fixed part and at most 32 bytes of app data) and the signature verifies against the key over key, timestamp and all of the app data. The record then carries `advert`, the whole payload as received, and `sender`, the key.

That is the firmware's check (`Mesh::onRecvPacket`) made stricter in one thing. The firmware cuts app data to 32 bytes before it checks the signature, so it also takes an advert with more bytes after them, and no signature covers those. Anyone could add such bytes to a node's true advert and so make any number of packets, each with its own hash, each "by" that node. An advert payload longer than 132 bytes is therefore reported as a record with no `advert` and no `sender`, and `VerifyHeardAdvert` refuses it. Stock firmware never sends one: `Mesh::createAdvert` refuses app data over 32 bytes and puts nothing after it.

**Anyone holding the record can verify it** (`meshproto.VerifyHeardAdvert(payload, hash)`), and the relay does before it hands a record on:

1. the first 8 bytes of SHA-256 over the byte `0x04` and `advert` are the record's `hash` (`Packet::calculatePacketHash`: the payload type, then the payload, nothing else for an advert): this advert is the packet the record is of, as far as an 8-byte hash says;
2. the signature in `advert` is the key's own over every other byte of it: only the node that holds the key made this advert.

`sender` is then read from `advert`. A record whose `advert` fails either check, or that has a `sender` and no `advert`, is handed on without both and counted (`heard_unverified_total`).

What that is worth: the claim "node K made this advert" rests on the signature and is as strong as Ed25519, whatever the hash. The hash only ties the advert to the record, at the strength of 8 bytes (see "What that proves" below): someone who holds a key of their own can look for an advert of theirs whose hash equals that of a packet already heard, at about 2^64/N tries for N packets. What a host can do cheaply is what anyone in radio range can: report an advert the node really sent, at a time or place it wasn't heard (a replay). The record's path and signal are the bridge's word, as before.

**What leaves the host.** The whole advert payload: the node's key, the advert's timestamp, its signature, and the app data, which holds the node's name and, when the node gives one, its position. A node sends all of it unencrypted, and the mesh repeats it; it is the same data MeshCore maps show. It leaves the host's machine inside `advert`, for every advert the radio hears. A bridge that reports `heard` reports this; it isn't a separate choice and doesn't depend on `heard_channels`. `host.share_heard = false` is its switch.

#### Public channel messages

Until this existed, no byte of a payload left the host's machine. Public channel messages are the one exception, and it is narrow by construction:

- **The relay asks by name only.** `welcome.heard_channels` is a list of at most 16 names. A name is either `Public`, the firmware's built-in public channel whose key is published (`PUBLIC_GROUP_PSK` in MeshCore `examples/companion_radio/MyMesh.cpp`), or a hashtag name such as `#fire`, whose key is the first 16 bytes of SHA-256 over the name (MeshCore `docs/companion_protocol.md`, "Channel Types"). Anyone with a radio reads `Public`; anyone who knows or can guess a hashtag channel's name reads that channel.
- **A hashtag channel is public by that rule, whatever its users take it for.** A group that keeps a hashtag name to itself and uses it as a private channel is not private: whoever learns or guesses the name reads it, and so does a bridge whose relay names it. The relay chooses the names, and nothing in the protocol tells it which hashtag channels their users think of as public. That judgment is the relay operator's. What the protocol does give the host is the list: `meshbridge status` shows every name the relay asked for, the ones reported and the ones refused.
- **There is no field for a key**, and no name leads to a private channel: a private channel's key is random, and the bridge only ever derives a key from one of those two rules. The bridge ignores any other name (`public`, `Family`, a key in hex) and shows the host that it was asked. Public channels' names past the 16th are ignored too, and status says how many.
- **A name is what it looks like.** A name holding a control character, a Unicode format character (category Cf: direction overrides, zero-width spaces and joiners, a byte order mark) or a line or paragraph separator (Zl, Zp) is refused, as it could pass for another name on the host's screen. Status prints names in quotes with everything outside plain ASCII as an escape.
- **The bridge reads the message on the host's machine.** For a channel text packet (`kind` 5) whose 1-byte channel hash is a requested channel's, it checks the packet's 2-byte MAC with that channel's key. Channels can share a hash, so a mismatch means "not this channel" and the next requested channel with that hash is tried. When the MAC holds it decrypts (AES-128, each block alone) and reads the plaintext as the firmware does (`BaseChatMesh::onGroupDataRecv`): a 4-byte timestamp, a type byte, then `<sender>: <text>` up to the first NUL. It reports a message only if the type is plain text (the type byte's upper six bits are 0), the name and the text are valid UTF-8, the name is 1 to 64 bytes and the text 1 to 160. Characters a reader can't see for what they are are removed from both: control characters (Cc) and format characters (Cf). A tab, a line break, or a line or paragraph separator (Zl, Zp) becomes a space. A name or text with nothing visible left is not reported. The timestamp is reported as it is.
- **Anything else is the record it always was**, with no `message`: another channel, a private channel, a wrong MAC, a signed or CLI text type, text that isn't UTF-8, a name or text over the size. Channel data packets (`kind` 6) and direct messages (`kind` 2) are never looked at.
- A 2-byte MAC and a 1-byte hash mean a packet of another channel passes both about once in 16 million packets (once in 65,536 of those that share the hash). What comes out then is noise, since it was encrypted with another key: it is not that channel's text, and it would also have to be valid UTF-8 with a `: ` in it to be reported.
- **What leaves the host** for such a message is `plain`: the raw bytes as sent (timestamp, type byte, the name and the text), including any characters that are cleaned out of the derived `sender` and `text`. Nothing else of the packet does.
- **The host decides.** `host.share_messages = false` keeps the records and never the `message`; `host.share_heard = false` stops the records altogether. `meshbridge status` names the channels whose messages are being reported, and any name it refused.
- **Anyone holding the record can verify the message** (`meshproto.VerifyHeardMessage(channel, plain, hash)`). Pad `plain` with zeros to a whole number of 16-byte blocks, encrypt each block alone with the channel's key (AES-128), put in front the first 2 bytes of HMAC-SHA256 over the ciphertext (keyed with the key followed by 16 zero bytes) and, in front of that, the channel hash byte. The first 8 bytes of SHA-256 over the byte `0x05` and that payload must be the record's `hash` (`Packet::calculatePacketHash`: the payload type, then the payload, nothing else for a channel text packet). Then `plain` is taken as what the packet with that hash said (how strongly: see "What that proves" below), and `sender`, `text` and `sent_at` are read from it and cleaned. A sender may pad with more zero blocks than needed, so each length up to the largest packet (176 bytes of plaintext) is tried. `plain` must be 5 to 176 bytes with no NUL after its fifth byte.
- **The bridge reports only what verifies**, by doing that round trip itself. Read in the `companion-v1.19.0` source, every channel text packet the firmware makes does: `Utils::encrypt` pads the last block with zeros and adds nothing else, and both callers that send channel text pass the text's length without its NUL (`BaseChatMesh::sendGroupMessage`, and `examples/simple_secure_chat/main.cpp`, which passes `5 + strlen`). Other firmware and other clients were not looked at. A packet with anything but zeros after its text's first NUL is one the firmware would show but no record reports a message for, since the text alone can't give the packet back.
- **The relay verifies before it hands a record on.** It keeps a `message` only on a `kind` 5 record, whose `plain` verifies against `hash` for a channel whose hash is the record's `channel`, that it asked that session for, and whose timestamp is from 2020-01-01 to one day ahead of the relay's clock. It reads the sender name, text and timestamp from `plain` itself, cleaned as the bridge cleans them, whatever the bridge put in those fields. Otherwise it drops the `message` and keeps the record, counting which it was: `heard_unverified_total` (it didn't verify), `heard_unasked_total` (a true message of a channel not asked for) or `heard_wrong_clock_total` (a true message with a timestamp outside those bounds). A node whose clock was never set is not rare on a mesh; for now its messages are dropped like the others, and the third counter says how many. Inside the bounds the timestamp is still the sender's word.
- **What that proves, and how strongly.** The binding is the firmware's 8-byte packet hash, the same one every node uses to tell a packet it has seen from a new one (`SimpleMeshTables::wasSeen`). So a verified `plain` is what the packet with that hash said, to the strength of 64 bits and no more:
  - to pass other words off under the hash of one given packet takes about 2^64 tries;
  - under any one of N packets already heard, about 2^64/N;
  - whoever writes both texts can find two with the same hash in about 2^32 tries, send one and have a bridge of theirs report the other.

  One gateway's host can't cheaply publish a text under the hash of a packet other gateways heard, and the first record to arrive has no say over the rest. A consumer that needs more than 64 bits compares `plain` (or `advert`) across the gateways that reported a hash; the relay does not, it checks each record alone. None of this proves the packet was ever on the air: a public channel's key is public, so anyone can make a packet, and so its hash, for any text under any name; a host who invents one could as well have sent it from a radio. In short, a message or an advert sender in a record can be forged only by someone who could also have transmitted that packet, or who spent the work above.
- **Never logged.** Neither the bridge nor the relay logs a message's text or sender name. The bridge logs which channels it reports.
- **The sender name inside a real message is still whatever its author typed**, and so is the timestamp. Channel messages aren't signed: anyone can send one under any name and with any time. Whoever shows `sender` and `text` must treat both as text a stranger typed, and order messages by when they were heard (`t`), not by `sent_at`.
- **While a client holds a lease, nothing here applies to what it gets.** These rules are about what the bridge reports by itself. A lease holder gets every frame the node sends it, as always.

Read from the MeshCore `companion-v1.19.0` source, not yet tried on a radio. One Public-channel packet in the tests (`meshproto/heardmessage_test.go`) was worked out apart from this code, with Python's `hashlib`/`hmac` and `openssl`, following `Utils::encryptThenMAC`; its plaintext verifies against its hash.

### `relink` (relay → bridge)

```json
{ "type": "relink" }
```

The bridge closes and reopens its connection to the node, then re-runs the identity check and sends `node_status`. Used to clear a stuck node session.

### `restart` (relay → bridge, optional)

```json
{ "type": "restart" }
```

Sent when an admin asks for it (`POST /gateways/{name}/restart`, `meshbridge admin restart`). A bridge installed as a service exits, and its service manager starts it again: systemd after 5 seconds (`Restart=always`); Windows after 5 seconds, then 15, then 60 for each further restart within a day (the service's recovery settings, which count every restart as a failure). It comes back with a new `hello`, having forgotten anything it kept only in memory. Any client session ends.

A bridge not started by that service (run by hand, or by a systemd unit from before v0.7.0 that lacks `run -service`) logs the request and keeps running, because nothing is known to start it again. Bridges before v0.18.1 ignore the message, as they do any unknown type. The relay gets no reply either way: the bridge going offline and reconnecting is the sign that it restarted.

### `update_available` (relay → bridge, optional)

```json
{ "type": "update_available", "version": "v0.7.0", "url": "https://github.com/sierragridteam/sierra-meshrelay/releases/download/v0.7.0", "sha256": "", "sig": "" }
```

The relay offers the release an admin chose (`PUT /bridge-update`) to each bridge running something else, when it connects and each time an admin sets the choice. `url` is the release's download directory. The relay doesn't vouch for it: the bridge downloads `SHA256SUMS` and `SHA256SUMS.sig` from there and installs only if the signature verifies against a release key built into the bridge, and the archive for its platform matches. The signature is ed25519 over `meshbridge release <version>\n` followed by `SHA256SUMS`, base64. `sha256` and `sig` are unused (empty).

A bridge with an ML-DSA release key built in also downloads `SHA256SUMS.mldsa.sig` and requires both signatures: it is ML-DSA-65 (FIPS 204) over the same message, with the context string `meshbridge-release-mldsa65-v1`, base64. A release without it, or with one that doesn't verify, is refused. A bridge with no ML-DSA key built in (every version before the key was added) never requests that file and ignores it.

meshbridge installs only newer versions, only as an installed service, and only while no client is attached. A bridge may ignore the message (`host.auto_update = false`, or a bridge run by hand), and older bridges just log it.

### `log` (bridge → relay, optional)

```json
{ "type": "log", "entries": [ { "seq": 41, "t": "2026-11-06T17:19:11Z", "level": "WARN", "msg": "node not found; scanning the LAN", "attrs": { "addr": "192.168.1.50:5000" } } ], "lost": 2 }
```

The bridge's recent log lines (Info and above), so SIERRA admins can see why a bridge is stuck without reaching the host's computer. The bridge sends lines logged while it was offline once it connects, and `lost` counts lines it dropped before it could send them.

- Never frame payloads, and never secrets: a bridge redacts attributes named like `token`, `password`, `passphrase`, `secret`, `pin` or `key`.
- A message stays under 7 KiB. The relay keeps at most 100 entries per message, 120 per minute per session, and the newest 1,000 per gateway, and shows them only to admins (`GET /gateways/<name>/logs`).
- Hosts can turn it off with `host.send_logs = false`.

### `error` (either direction)

```json
{ "type": "error", "code": "frame_too_large", "message": "…" }
```

Codes the relay sends: `hello_required`, `unsupported_protocol`, `frame_too_large`, `busy`, `gateway_offline`, `pubkey_mismatch`, `pubkey_unverified`, `node_<state>`, `renew_denied`, `unknown_lease`. Treat `message` as free text and don't rely on its content. The relay logs only the `code` and the length of `message` for an `error` that a bridge sends.

## Client ↔ relay control messages

### Getting a lease

A client gets a lease by connecting. The relay grants one only when the bridge is online, the node is `connected`, and the node's pubkey matches the gateway's pinned key. Otherwise:

- **Gateway busy:** the relay sends `error` with `code: "busy"` and closes with 4029.
- **Gateway unavailable:** the relay sends `gateway_status`, then `error` with a `code` (`gateway_offline`, `pubkey_mismatch`, `pubkey_unverified`, or `node_<state>`), then closes with 1000.

An `admin` can append `?preempt=1` to the client URL. That takes the lease from its current holder, who gets `lease_ending` with reason `preempted`. A non-admin who asks for preemption gets HTTP 403.

### `lease` (relay → client, after a successful upgrade)

```json
{ "type": "lease", "lease": "l_91ad…", "gateway": "avery-ridge", "expires_at": "2026-11-03T23:21:00Z", "node": { "state": "connected", "pubkey": "…", "name": "…" } }
```

The client may send binary frames after `lease`. The client is responsible for the normal companion handshake (`APP_START`, etc.).

### `lease_ending` (relay → client)

```json
{ "type": "lease_ending", "lease": "l_91ad…", "in_s": 60, "reason": "expiry" }
```

`reason` is one of the following. A client must treat any reason it doesn't recognize as "the lease is ending."

- `expiry`: the lease ran out.
- `preempted`: an admin took over.
- `gateway_offline`: the bridge disconnected.
- `idle`: no frames in either direction for 10 min.
- `revoked`: the client's token was revoked, the gateway was deleted, or the host left the network.
- `pubkey_mismatch`: the node started reporting a pubkey that doesn't match the pin.
- `relay_shutdown`: the relay is restarting.
- `host_paused`: the host paused sharing. Always `in_s: 0`.

With `in_s` > 0 it's a warning: the relay sends one 60 s before expiry, and a `renew` cancels it. With `in_s: 0` the lease has already ended, and the relay closes the socket with 1000.

`renew` extends the lease by another 30 min. Renewals stop at 8 h from the start of the lease. After that the relay answers `renew` with `error` `renew_denied`. A `renew` for a different lease id gets `error` `unknown_lease`.

### `renew` (client → relay)

```json
{ "type": "renew", "lease": "l_91ad…" }
```

Extends the lease if policy allows. The relay answers with a new `lease` message.

### `gateway_status` (relay → client, on change)

```json
{ "type": "gateway_status", "bridge": "offline", "node": { "state": "disconnected" } }
{ "type": "gateway_status", "bridge": "online", "node": { "state": "paused", "until": "2026-11-04T01:30:00Z" } }
```

## Pairing (HTTP)

A freshly installed bridge has no token. There are two ways to get one, and both end with the relay delivering the token straight to the bridge, so nobody copies a secret.

- **Passphrase (pre-approved).** An admin creates an invite ahead of time and gives the host a passphrase, for example `maple-river-quartz-otter`. The host types it into setup, and the bridge is approved immediately with no waiting.
- **Device code (approve on the spot).** The bridge shows a short code, the host texts it to an admin, and the admin approves it. This is the same pattern as signing a TV app into an account, and it's the fallback when the host has no passphrase.

All JSON over HTTPS, under `https://data.sierragridteam.org/mesh/relay/api/`.

### `POST pair/start` (bridge, no auth)

Request:
```json
{
  "agent": { "name": "meshbridge", "version": "0.3.1", "os": "windows", "arch": "amd64" },
  "host_label": "Jay's PC",
  "node": { "state": "connected", "pubkey": "…", "name": "JayNode", "fw": "1.18.0", "model": "Heltec V4", "link": "serial" }
}
```
- `host_label` is optional and comes from the computer name. It helps the admin recognize the request.
- `node` may be `{ "state": "disconnected" }` if no node has been found yet. Pairing can happen first.
- `passphrase` is optional. If present, the relay redeems the matching invite (see Passphrase invites below).

Response `200` with a valid passphrase. The response is approved immediately, with no polling:
```json
{
  "status": "approved",
  "gateway": "jay-murphys",
  "token": "smb_…",
  "relay": "wss://data.sierragridteam.org/mesh/relay",
  "expected_pubkey": "…"
}
```

With a bad passphrase, the response is HTTP `403` `{ "error": "invalid_passphrase" }`. That one status covers wrong, expired, used-up, and revoked passphrases, so a guesser learns nothing. The bridge says "That passphrase didn't work" and offers the device-code flow instead.

Response `200` without a passphrase (device-code flow):
```json
{
  "pair_id": "p_3c9e…",
  "poll_secret": "random 32 bytes, base64url",
  "user_code": "K7M-4QX",
  "verification_url": "https://data.sierragridteam.org/mesh/pair?code=K7M-4QX",
  "expires_in": 600,
  "interval": 5
}
```
- `user_code`: 6 characters from an unambiguous alphabet (no `0 O 1 I L`), shown as `XXX-XXX`.
- The bridge shows `user_code` large, plus the URL and a "text this code to your SIERRA contact" hint.
- The relay rate-limits `pair/start` per source IP and caps pending pairs. It returns HTTP 429 when either limit is hit.

### `POST pair/poll` (bridge)

Request: `{ "pair_id": "…", "poll_secret": "…" }`. Poll every `interval` seconds.

| Response | Meaning |
|---|---|
| `{"status":"pending"}` | Keep polling |
| `{"status":"approved","gateway":"jay-murphys","token":"smb_…","relay":"wss://data.sierragridteam.org/mesh/relay","expected_pubkey":"…"}` | Done. Delivered **exactly once**; the pairing record is then consumed. |
| `{"status":"denied"}` | Admin rejected it. Show a friendly message. |
| `{"status":"expired"}` | Code timed out, or it was already consumed. Offer "Get a new code." |
| HTTP 429 | Polling too fast. Back off. |

- `poll_secret` is what protects the token. Knowing `user_code` alone can't collect it. The relay compares it in constant time.
- `expected_pubkey` is the pubkey the admin approved, usually the one reported in `pair/start`. The bridge saves it to config. The relay pins the same key for the gateway, so the bridge's first `hello` passes the pin check.

### Approval (admin side)

Admins approve through the relay admin API or the admin page at `https://data.sierragridteam.org/mesh/pair`; see the relay spec. Approval either creates a new gateway or **re-pairs an existing one** (for example, the host replaced their PC). Re-pairing rotates that gateway's token. Any old bridge session is closed with 4001.

### Passphrase invites

An invite is an approval created ahead of time. An admin creates it through the admin API, and the relay returns the passphrase **once**. The admin sends it to the host by text, email, or printed card.

**Passphrase format**
- 4 words from a fixed list of 2,048 short, common, easy-to-spell English words (≈44 bits).
- Joined by hyphens, all lowercase, e.g. `maple-river-quartz-otter`.

**Matching is forgiving.** The relay lowercases the input and treats spaces, hyphens, commas, and runs of them as separators. So `Maple River quartz  otter` matches. Hosts type passphrases from text messages on phones, and autocorrect and capitalization shouldn't make them fail.

**Invite fields**
| Field | Meaning |
|---|---|
| `gateway` | Gateway name the redeemer gets. If the gateway already exists, redeeming re-pairs it (rotating the token). Omit it for a multi-use invite. |
| `name_prefix` | For multi-use invites: gateways are named `<prefix>-<n>`, e.g. `workshop-1`, `workshop-2`. Gateways can't be renamed: to change a name, an admin removes the gateway and sends a new invite. |
| `max_uses` | Default 1. Above 1 is for setup sessions where several hosts install at once. |
| `expires_at` | Default 7 days, max 30. |
| `expected_pubkey` | Optional. If set, the bridge's reported node pubkey must match or the redemption fails with `invalid_passphrase`. If unset, the node pubkey reported at redemption is pinned. If no node was connected at redemption, the first pubkey in `hello` is pinned. |
| `note` | Free text for admins, e.g. "Jay, Murphys, Heltec V4". |

**Security**
- The passphrase is a bearer secret with limited uses. The relay stores only a hash. Use a slow hash (argon2id or bcrypt), because 44 bits isn't enough against an offline attack on a fast hash.
- Rate-limit `pair/start` attempts that include a passphrase: per source IP (e.g. 10 per hour) and globally. With that limit, guessing 44 bits online is impractical.
- Every redemption is logged and notifies admins: gateway, invite, source IP, host label, node pubkey.
- Invites can be revoked before use. Revoking doesn't affect gateways already created from it. Revoke those separately.

**Deep link (optional, recommended)**
`sierramesh://pair?passphrase=maple-river-quartz-otter`
On a machine with meshbridge installed, opening this link opens setup with the passphrase filled in. The admin can text the link instead of the bare passphrase, so the host just taps it. The bridge still shows the passphrase and asks the host to confirm before redeeming it. A link alone must never pair a machine silently.

## Bridge self-service (HTTP)

Authenticated with the bridge token: `Authorization: Bearer smb_…`.

### Changing the node: `gateway/node`

| Method & path | Does |
|---|---|
| `POST gateway/node` `{pubkey}` | The host switched this gateway to another node (`meshbridge change-node`). The relay pins the gateway to `pubkey` at once and records a `node_changed` event (`old… → new… by the host`). Answers `{gateway, changed}`; `changed` is false if it was already pinned to that node. 400 for a malformed pubkey. |

The relay can't verify a node's identity (the bridge reports it), so the pin guards against a different node answering by accident, not against the host. A change the host makes explicitly takes effect at once. A different node that answers without one still blocks leases until the host runs `change-node` or an admin accepts it (`POST /gateways/<name>/accept-pubkey`, `meshbridge admin accept-node`).

### Shared repeaters: `gateway/repeaters`

A host shares a MeshCore repeater with SIERRA by giving its password (the admin one; the read-only or the guest one is accepted too). The relay then logs in to it over the mesh, through this gateway or any other in range, to read its status. Before sharing, the bridge must tell the host that any SIERRA gateway in range may be used to log in to the repeater.

| Method & path | Does |
|---|---|
| `GET gateway/repeaters/nearby` | The repeaters in this gateway's node's contacts: `{repeaters: [{pubkey, name, last_advert, shared}]}`. Takes a short lease on the node; 409 if it's busy or paused. |
| `POST gateway/repeaters` `{pubkey, password, name?}` | Log in to the repeater through this gateway's node, read its status, and if that works, store the password. Answers `{repeater, check: {name, access, status, telemetry, gateway}}`. 403 for a wrong password, 504 if the repeater doesn't answer, 409 if the node is busy or paused or another gateway already shared it, 503 if the relay can't store passwords. Can take up to a minute. |
| `POST gateway/repeaters/stream` | The same, answered as a stream of JSON lines (`application/x-ndjson`, always HTTP 200) while the check runs: `{progress: "logging in to the repeater over the mesh"}` for each step, `{waiting: <seconds>}` every 15 s between steps (which also keeps proxies from dropping a quiet connection), then `{result: …}` with the answer above, or `{error: {status, message}}` with the status and message the unstreamed route would give. A check can take a few minutes when the login and status read are both retried by flood. Each step is also recorded as a `repeater_add` event on the gateway, with `failed: …` if the check fails. |
| `GET gateway/repeaters` | The repeaters this gateway shared (never the password) |
| `DELETE gateway/repeaters/<pubkey>` | Stop sharing one this gateway shared; the password is deleted |

`access` is `guest`, `read_only` or `admin`: what the password logged in as (the repeater's ACL role: 0 guest, 1 read-only or 2 read-write, 3 admin). `read_only` is the repeater's `ro.password` (firmware 1.19); with it or `admin` the relay can subscribe to the repeater's telemetry pushes, which a guest can't. The node's contacts are left as they were: a repeater added as a contact for the check is removed after.

### `POST gateway/leave`

The host clicked "Leave SIERRA network." The relay revokes the token, marks the gateway `left` (keeping its history), closes the live session with 4001, and notifies admins. Active leases end with reason `revoked`. The bridge then deletes its token and, if asked, uninstalls its service.

### `POST gateway/diagnostics`

Upload a diagnostics bundle the host chose to send.
- Body: `application/zip`, at most 5 MB (HTTP 413 if larger).
- Contents: bridge logs, redacted config (no token), a status snapshot, OS and version, serial port list, network interface summary.
- Must not contain companion frame payloads.
- Response: `{ "id": "d_…", "received_at": "…" }`. The bridge shows the host "Sent. Reference d_…".
- The relay keeps bundles for 30 days, visible to admins only.

## Identity check (bridge)

When the bridge opens the node link, it sends `APP_START` with app name `sierra-meshbridge`, reads `SELF_INFO`, and takes the node's public key and name from it. It then sends `DEVICE_QUERY` and reads `DEVICE_INFO` for the firmware version and board model (`hello.node.fw` and `model`). That step is best effort: a node that doesn't answer still passes. `DEVICE_INFO` also carries the node's BLE PIN, so the bridge reads only those two fields and never logs the frame.

- If `expected_pubkey` is configured and doesn't match, the node is `mismatch`. The bridge reports it and forwards nothing.
- If `expected_pubkey` isn't configured, the bridge reports the key it found. The relay pins it on first sight and flags any later change.

This is the only time the bridge parses companion frames.

A node in `mismatch` is still reported with its `pubkey` and `name`, so an admin can see which node is plugged in. The relay only pins keys from a `connected` node.

## Keepalive and close

- Both sides send WebSocket pings every `ping_interval_s` (default 25 s). This keeps proxies with an idle timeout of about 100 s from dropping the socket.
- Either side closes after 3 missed pongs.

Close codes:

| Code | Meaning | Bridge reaction |
|---|---|---|
| 1000 | Normal | Reconnect with backoff |
| 1001 | Going away: the relay is restarting | Reconnect with backoff |
| 1009 | Message too big (text over 8 KiB) | Reconnect with backoff, and fix the sender |
| 4001 | Bad or revoked token | Back off 15 min, log loudly |
| 4002 | Gateway name doesn't match token | Back off 15 min, log loudly |
| 4003 | Protocol error or missing `hello` | Reconnect with backoff |
| 4004 | Unsupported protocol version | Back off 1 h, log "update required" |
| 4009 | Replaced: a newer session for this gateway connected | Reconnect with backoff (2 bridges with the same token will flap; that's visible in relay logs) |
| 4029 | (Client) Gateway busy, lease held by someone else | n/a |

Bridge reconnect backoff: start at 1 s, double up to 60 s, add ±20% jitter. Reset after 5 minutes connected.

## Client libraries

Any client of `sierra-mesh-client.v1` is a normal MeshCore companion app, connected through the relay instead of TCP or serial. It must:

- Send each companion frame payload as one binary message, with no `<` header and no length. Received binary messages are payloads too.
- Wait for `lease` before sending frames, then do the normal companion handshake (`APP_START` etc.).
- Handle `lease_ending`. When `in_s > 0` and the app is still in use, send `renew` automatically. Treat `in_s: 0`, or any unknown `reason`, as disconnected.
- Turn relay `error` codes into clear messages: `busy`, `gateway_offline`, `node_paused`, `pubkey_mismatch`, `pubkey_unverified`, `renew_denied`. Never show the `message` field as if it were authoritative.
- Reconnect only when the user or app asks to. Don't auto-reconnect in a loop on 4029, because someone else holds the lease.

### meshcore-ts

Add a relay transport next to `tcp()` and `serial()`:

```ts
const client = await MeshCoreClient.relay({
  url: "wss://data.sierragridteam.org/mesh/relay",
  gateway: "avery-ridge",
  token: process.env.SIERRA_MESH_TOKEN,      // Node: bearer header
  // or: ticket: "smt_…"                     // browser: one-time ticket
});
```

- Implement it as a meshcore.js connection class whose send and receive work on frame payloads. That's a small adapter, since meshcore.js already frames payloads for its TCP and serial connections.
- Expose lease events (`lease`, `leaseEnding`, `gatewayStatus`) as typed events. Expose relay errors as typed errors.
- Node gets the `Authorization` header through the WebSocket library's headers option. In the browser, accept only `ticket`.

### meshcore-mcp

Add a third transport option next to `MESHCORE_HOST` and `MESHCORE_SERIAL_PATH`. Exactly one of the three must be set.

```
MESHCORE_RELAY_URL=wss://data.sierragridteam.org/mesh/relay
MESHCORE_RELAY_GATEWAY=avery-ridge
MESHCORE_RELAY_TOKEN=smc_…
```

- Use a host token for that gateway (`smh_…`). The `agent` role is retired for tokens; outside software has no token kind of its own yet.
- Show lease state in the MCP server's status output. That way an agent can tell "someone else has this gateway" apart from "the gateway is down."

## Testing

- **End-to-end tests** (`e2e/` in `dpup/sierra-meshrelay`) run the real relay and the real bridge in one process, with a fake node and a real client. Each side also has its own tests: the relay against a scripted bridge and client, the bridge against a scripted relay.
- **meshcore-sim** is the reference fake node. meshbridge's tests run it as a TCP companion (if it can't listen on TCP yet, that's a small addition to make there). This tests the bridge against an independent implementation, not one written alongside it.
- **End-to-end:** meshcore-sim → meshbridge → relay → meshcore-ts relay transport. A meshcore-ts client should get identical results whether it connects to meshcore-sim over TCP directly or through the relay. That's the main end-to-end test.

## Versioning

- The subprotocol name carries the major version. Breaking changes mean `v2` and a new subprotocol name.
- Additive changes (new optional fields, new message types) keep `v1`. Receivers ignore unknown fields and types.
- `heard_channels`, the `messages` offer and a record's `advert`, `sender` and `message` are such additions (December 2026). A bridge from before them ignores `heard_channels` and sends records without those fields; a relay from before them never sends `heard_channels`, so a new bridge reads no message for it, and it ignores an advert record's `advert` and `sender`.
- `hello.protocol` carries the same major version as a sanity check.

## Design constraint

Keep the protocol small enough for a future embedded bridge (ESP32-class): JSON control messages are tiny and infrequent, binary frames are passed through unchanged apart from the stateless node command policy, and nothing requires the bridge to keep companion-protocol state beyond the identity check. Listening is optional for that reason: a bridge that can't buffer `heard` records doesn't offer it.
