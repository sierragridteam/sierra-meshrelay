# Handoff: SIERRA Mesh Relay (data server)

*The relay's service spec and design decisions. Read the wire spec first: [PROTOCOL.md](../PROTOCOL.md). The relay's code is the `relay` package in this repo. The deployed binary (`cmd/mesh-relay`), its `prefab.yaml` config, and the deploy pipeline live in [sierragridteam/sierra-data](https://github.com/sierragridteam/sierra-data), so references below to `prefab.yaml`, `make relay-token`, `make ecs-deploy` and `deploy-handoff.md` are about that repo.*

## What we're building

SIERRA is setting up several MeshCore gateways at volunteers' houses. Each gateway is a stock MeshCore companion radio plus a bridge program. The bridge dials **out** to this relay over WebSocket. Nothing connects in to the houses, so this works behind CGNAT and needs no router changes.

The relay is the meeting point. Bridges attach to it, and authenticated clients reach a node through it. Later, the relay will also poll repeaters for telemetry. That's out of scope now, but the design leaves room for it.

## Hard requirements

1. **No public path to a node.** Every route to a node needs a valid token. No anonymous endpoint, no debug backdoor, no open TCP port that reaches a node.
2. **Separate process.** Run the relay as its own service, routed at `/mesh/relay/*` by the existing reverse proxy. A relay crash or restart must not affect the hazard and news feeds, and vice versa.
3. **Don't log payloads.** Binary frames can contain private messages and channel secrets (`CHANNEL_INFO` returns the 16-byte key). Log metadata only: sizes, counts, timing. A per-gateway debug flag that logs payloads is fine if it's off by default and logged when turned on.
4. **Store tokens hashed.** Show a token once, when it's created, then keep only a hash (SHA-256 is fine for 32 random bytes).
5. **Remote sessions don't get the node's secrets.** The relay applies the node command policy (PROTOCOL.md, package `nodepolicy`) to every lease, including in-process ones (`Relay.Send`): no private key export or import, no factory reset, no `get wifi.pwd`, no contact given remote CLI, no wadamesh firmware update (`ota`), and private key replies are dropped. A refused frame is answered with `RESP_CODE_DISABLED`, logged by reason, and counted in `frames_refused_total`.

## Scope: phase 1 (build now)

### Bridge endpoint

`wss://data.sierragridteam.org/mesh/relay/<gateway>/dial`. Implement it as the protocol spec describes:

- Authenticate the token against `<gateway>`, then require `hello` within 10 s and send `welcome`.
- Allow one active bridge session per gateway. A new valid session replaces the old one (close the old one with 4009).
- Track per gateway: online/offline, last seen, agent version/os/arch, link kind, node state, node pubkey, the last `stats`.
- **Pubkey pinning:** store the first pubkey reported per gateway, or the one set by an admin. On a mismatch, mark the gateway `mismatch` and refuse client leases until an admin accepts the new key.

### Client endpoint

`wss://data.sierragridteam.org/mesh/relay/<gateway>` with a client token.

- **One lease per gateway at a time.** The companion protocol supports only one app session per node, so this is exclusive. If a lease is already held, reject with close 4029.
- Lease length: 30 min by default, renewable with `renew`. It also expires after 10 min with no frames in either direction.
- When the gateway is offline, accept the upgrade, send `gateway_status` (offline), and close. Don't hang.
- Forward binary frames unchanged in both directions between the lease holder and the bridge, except those the node command policy refuses (hard requirement 5). Send `attach`/`detach` to the bridge.
- Admins can preempt a lease: send the holder `lease_ending` with reason `preempted`, then hand the lease over.
- Audit log: who held which gateway's lease, from when to when, frame counts.

### Roles

A client token carries one of two roles:

| Role | Token | Can |
|---|---|---|
| `admin` | `smc_…` | Everything: the API (creating gateways, issuing and revoking tokens, accepting pubkey changes, status), leases on any gateway, preempting leases |
| `host` | `smh_…` | A lease on **one** gateway (`meshbridge connect`), nothing else: no API, no preempting |

- **Host tokens** are named `<gateway>.<label>` (the relay builds the name), expire (180 days by default, at most 730), and a gateway has at most 5 at once. Each is recorded as an `access_issued` event on its gateway. A host token opens its gateway only if it was issued after the gateway was created, so a reused gateway name never inherits old tokens.
- **Revoked automatically** when the gateway's bridge token is rotated (it may have leaked), when the gateway is re-paired (it may now be someone else's), and when the gateway is deleted. Each records an `access_revoked` event; active leases end.
- **The prefix matches the role.** An `smh_` token is always a host token, and an `smc_` token never is. A relay from before host tokens (v0.14.0 and earlier) accepts only `smc_`, so rolling back fails closed instead of letting host tokens open every gateway.
- **Retired roles.** `operator` and `agent` tokens, issued before v0.15.0, are refused everywhere (403, "tokens with the operator role no longer work"). `PATCH /clients/<name> {"role": "admin"}` turns one into an admin token. In-process lease holders (the relay's repeater checks, sierra-data's pollers) still lease with these roles; they pass no token.
- **Expiry and last use.** An expired token gets 401 "this token has expired", which doesn't count toward the IP lockout. A lease ends when its token expires, however it's renewed. Issuing a host token clears its gateway's expired ones. The relay records each token's last use, at most hourly.
- **Revocation fails closed.** Rotation and re-pair revoke the access tokens first; if that fails, the bridge token isn't rotated (or the gateway re-paired) and the admin retries. A token revoked while its lease was being granted loses the lease at once.

### Admin API

JSON over HTTPS under `/mesh/relay/api/`. Requires an `admin` token. A host token is refused (403).

| Method & path | Does |
|---|---|
| `POST /gateways` `{name, expected_pubkey?, notes?}` | Create a gateway. Returns its bridge token **once**. |
| `GET /gateways` | List with status: online, last seen, agent version, link, node state and pubkey, current lease |
| `GET /gateways/<name>` | Detail, including recent connect/disconnect events and last `stats` |
| `GET /gateways/<name>/logs?after=&limit=` | The bridge's recent log lines (`log` messages; newest 1,000 kept) and the relay's events for it. Admins only: they hold LAN addresses and host names. |
| `POST /gateways/<name>/rotate-token` | New bridge token (returned once). Old one stops working, and the live session is closed with 4001. |
| `POST /gateways/<name>/accept-pubkey` | Accept the node's current pubkey after a mismatch (`meshbridge admin accept-node`). A host can also switch their own gateway's node with `POST gateway/node` (`meshbridge change-node`); see PROTOCOL.md. |
| `POST /gateways/<name>/relink` | Send `relink` to the bridge |
| `GET /gateways/<name>/repeaters/nearby` | The repeaters in that gateway's node's contacts, as the bridge route `GET gateway/repeaters/nearby` returns them. For an admin sharing a repeater through any host's gateway. Takes a short lease on the node (client `repeater-list`); recorded as a `repeaters_listed` event on the gateway. |
| `DELETE /gateways/<name>` | Revoke and remove |
| `POST /clients` `{name, role: "admin", expires_in_days?, note?}` | Issue an admin token (a name without dots: `<gateway>.<label>` names host tokens). Returns the token **once**. |
| `POST /clients` `{role: "host", gateway, label, expires_in_days?, note?}` | Issue a host token for `gateway`, named `<gateway>.<label>`. Returns `{client, role, gateway, expires_at, token}`, the token **once**. 404 for an unknown gateway, 409 at the cap. |
| `PATCH /clients/<name>` `{role: "admin"}` | Turn an `operator` or `agent` token into an admin token. The only role change allowed. |
| `GET /clients` / `DELETE /clients/<name>` | List tokens (role, gateway, expiry, last use, issuer, note; never the hashes); revoke one, ending its leases |
| `GET /leases` | Current and recent leases (audit) |
| `GET /pairings` | Device codes waiting for approval: code, host label, source IP, the node the bridge reported |
| `POST /pairings/<code>/approve` `{gateway?, expected_pubkey?, notes?, repair?}` | Approve a code. Without `gateway`, the gateway is named after the reported node, or else the computer (`SIERRA Elmer` becomes `sierra-elmer`, then `-2`, `-3`… if taken). `GET /pairings` shows that name as `suggested_gateway`. Creates the gateway, or with `repair: true` re-pairs an existing one (rotating its token and closing its session with 4001). The pin is `expected_pubkey` or else the node the bridge reported. The code is case- and hyphen-insensitive. |
| `POST /pairings/<code>/deny` | Refuse a code; the bridge's next poll reads `denied` |
| `POST /invites` `{gateway? \| name_prefix?, max_uses?, expires_in_hours? \| expires_at?, expected_pubkey?, note?}` | Create a passphrase invite. Returns the passphrase and a `sierramesh://` link **once**. `gateway` names it (single use). `name_prefix` names gateways `<prefix>-1`, `-2`… (up to 100 uses). With neither, each gateway is named after its node when redeemed. Expires in 7 days by default, 30 at most. |
| `GET /invites` / `DELETE /invites/<id>` | List invites (never the passphrase) / revoke one. Revoking doesn't touch gateways already created from it. |
| `GET /bridge-update` / `PUT /bridge-update` `{version, gateways?}` | The release bridges should run, offered with `update_available` (see PROTOCOL.md). `gateways` limits it (a canary first); `version: ""` stops offering. `PUT` answers with the gateways it was sent to right away. Config `ReleaseBaseURL` says where releases live. |
| `GET /repeaters` | Shared repeaters (never a password): name, access (`guest`/`admin`), who shared it, last successful read, the gateway it came through, the last problem |
| `POST /repeaters` `{pubkey, gateway, password, name?}` | Share a repeater. The relay logs in to it through `gateway`'s node and reads its status first; the password is stored only if that works. Recorded as a `repeater_check` event on the gateway. |
| `POST /repeaters/stream` | The same, answered as a stream of steps: see `POST gateway/repeaters/stream` in [PROTOCOL.md](../PROTOCOL.md). Each step is recorded as a `repeater_add` event on the gateway. |
| `DELETE /repeaters/<pubkey>` | Stop sharing a repeater and delete its password |

A minimal read-only status page (gateways, online/offline, last seen) is a nice-to-have and is useful during the pilot.

### Pairing (implementation)

- **Bridge endpoints** `POST /api/pair/start` and `POST /api/pair/poll` have no auth: a bridge being paired has no token. They answer in the spec's exact shapes (`{"error":"invalid_passphrase"}` with 403, 429 when rate-limited) rather than the admin API's error envelope.
- **Device codes live in memory.** A relay restart drops pending codes, and the bridge's next poll reads `expired` (`meshbridge setup` offers a new code). Approval mints the gateway's token at once and holds it in memory until the bridge's next poll collects it, exactly once. The store only ever has its hash.
- **A poll needs the `poll_secret`.** Unknown, consumed, expired and wrong-secret polls all read `expired`. Polling faster than half the interval gets 429.
- **Passphrases** are four words from the BIP-39 English list (2,048 words, 44 bits), stored as bcrypt hashes in the `invites` table. Redemption compares against every active invite, which is fine at SIERRA's scale. Every failure (wrong, expired, used up, revoked, or a node that doesn't match `expected_pubkey`) is the same 403.
- **Limits:** `pair/start` 20 per IP per 10 min; passphrase attempts 10 per IP and 200 in total per hour; at most 50 pending codes. Tune with `Config.Pairing`.
- **Notifications:** each redemption or approval adds a `paired` or `repaired` gateway event and logs at warn level with the source IP and host label, so admins can spot one they didn't expect.
- **`Config.PublicBaseURL`** (default `https://data.sierragridteam.org`) builds the `verification_url` and the `relay` URL handed to a paired bridge.
- **Not built yet:** the approval page at `/mesh/pair`, which `verification_url` points to. Admins approve with `meshbridge admin` (below) or the API.
- **`meshbridge admin`** wraps these endpoints for admins: `pairings`, `approve <code> [gateway]`, `deny`, `invite [gateway]` (which prints a message to send the host, with the passphrase and the install one-liner), `invites`, `revoke`, `gateways` and `remove <gateway>` (deletes it: revokes its token and disconnects its bridge; there's no rename, so remove and re-invite instead). `update-bridges [vX.Y.Z|off] [-gateway a,b]` sets the bridge release; with no argument it only shows the current offer. `logs <gateway> [-n 50] [-f]` prints a bridge's recent log lines merged with the relay's connects and disconnects. It also covers shared repeaters: `repeaters`, `repeater add <pubkey> <gateway>`, `repeater remove`. It reads the admin token from `$MESHBRIDGE_ADMIN_TOKEN` or `~/.config/meshbridge/admin.token`.

### Shared repeaters (implementation)

A host shares a repeater with SIERRA so the relay can log in to it over the mesh and read its status (battery, airtime, packet counts, temperature). Hosts use `meshbridge repeater add|list|remove`, which calls the bridge self-service routes in [PROTOCOL.md](../PROTOCOL.md#bridge-self-service-http) with the bridge's own token. Admins use `meshbridge admin repeaters` and `admin repeater add|remove`. `admin repeater add <gateway>` lists what any host's gateway has heard and shares one through it; the host's gateway events record both uses of its node, and the repeater is the admin's, not in the host's `meshbridge repeater list`.

- **Checked before stored.** Sharing takes a lease on the gateway's node at normal priority (so it waits for nobody and yields to nobody), logs in, and reads the status. A wrong password, a repeater that doesn't answer, or a busy or paused node is reported and nothing is stored.
- **Host's node left as it was.** If the node doesn't have the repeater as a contact, it's added for the check and removed after. The node's clock is set if it's more than 5 minutes off, as every companion app does, because a repeater refuses a login whose timestamp isn't newer than the last one from that node.
- **Stale routes are reset.** A node keeps the direct route it last learned to a contact, and a route that stopped working (the repeater can't hear this node, or a hop moved) is never answered. If a login or status request over a stored route gets no reply, the check resets that route once (`CMD_RESET_PATH`, the apps' "Reset path") and floods; the node learns a working route from the reply. `RepeaterCheck.PathReset` says it happened.
- **Passwords** are sealed with AES-256-GCM under `Config.SecretKey` (sierra-data: `PF__MESH_RELAY__SECRET_KEY`, 32 bytes base64), with the repeater's pubkey as additional data. No API returns them; only `Relay.RepeaterCredentials`, for the in-process poller, opens them. Without the key, sharing answers 503.
- **Ownership.** The gateway that shared a repeater, or an admin, can remove it. Another gateway can't overwrite or remove it. Removing deletes the password.
- **Hosts are warned** that any SIERRA gateway in range may be used to log in, and are asked for the admin password; a read-only or guest one is accepted (a guest can read status; MeshCore repeaters answer `GET_STATUS` to guests).
- **Attempts and links.** Every check is recorded (`repeater_attempts`, kept 7 days): gateway, client, outcome (`ok`, `no_reply`, `refused`, or one that sent nothing: `not_known`, `unavailable`, `error`), the step it stopped at, whether the login flooded, and how long it took. The repeater listings (`GET /repeaters`, and a host's own) add `links`, each gateway's last 24 hours (tries over the mesh, successes, floods, median time of a success), which `meshbridge admin repeaters` and `meshbridge repeater list` print. `CheckRequest.FloodFirst` resets a stored route before logging in, for a link whose route just went unanswered.
- **Poll state.** The poller saves each repeater's schedule through `Relay.SetRepeaterPollState` (`repeater_poll_state`): its primary gateway, next cycle, consecutive failed cycles, whether it's hibernating (polled daily) or stopped on a refused password, whether it's waiting (cycles ended with no gateway able to try, and why), and its last reading (kept from the listings). `RepeaterCredentials` returns it, so a restart resumes the schedule, and the listings show it as `poll`. The policy itself lives in the poller (sierra-data `internal/relaytelemetry`). Removing a repeater deletes its attempts and state.
- **Adverts for islands.** A check also exports the repeater's last signed advert from the gateway's node (`CMD_EXPORT_CONTACT`, `RepeaterCheck.Advert`). sierra-data's poller forwards it to the Grid's `mesh.packet` stream, which verifies the signature, so a repeater whose adverts never reach the wider mesh can still be established.
- **Telemetry push (repeater firmware 1.19).** A repeater pushes its telemetry by itself, for a client that subscribed (`meshops.Subscribe`), when a watched value has moved by more than a threshold since its last push to that client. It looks once a minute. A subscription lasts at most an hour and is kept in the repeater's memory. A renewal doesn't restart the measure, so slow drift adds up to a push; a client the repeater has never pushed to gets one at its next look, whatever the values. `CheckRequest.Subscribe` asks for a subscription after the reads; `RepeaterCheck.Subscription` says how it went: `granted` (with the lifetime and the region pushes flood in), `not_allowed` (a guest login: nothing is sent), `no_reply` (firmware before 1.19 doesn't know the request, and says nothing), `not_granted` (the repeater has no region to push in), `not_known` (the check added the repeater to the node's contacts and removes it after; a node only reads pushes from its contacts, so nothing is sent), `failed` (the request couldn't be made; says nothing about the repeater). Only an unanswered or failed bare renewal fails the check. `SkipLogin` and `SkipStatus` make a check a bare renewal (one request and its answer) or a bare status read, for a repeater that still remembers the node's login; one that restarted doesn't answer, and the caller logs in again. A status read without a login that goes unanswered doesn't reset the route or flood, for that reason. A bare renewal through a node that doesn't keep the repeater as a contact is `ErrNotKnown`: nothing is added and nothing is asked. Without a login the check doesn't learn the access level: don't set `Subscribe` with `SkipLogin` for a share stored as `guest`. A push reaches the relay's `Listener` as a `Push` whose tag is the one subscribed with (see Listening below): a push doesn't say which repeater sent it, so the tag must (random bytes per repeater; never zero, never a clock reading). A push doesn't carry airtime, packet counts or noise floor; those still take a status read. Known firmware limit (1.19, read, not tried): on a board with a humidity sensor the repeater's comparison walks its telemetry with a wrong size for that entry, so thresholds on values after it (the temperature) are unreliable; the voltage comes first and is not affected.
- **A push can pose as a reply.** The companion firmware matches a status reply, and a login reply, by the sender's key alone. A push from a subscribed repeater that arrives while such a request is out is handed over as its answer, and the companion stops waiting for the real one. `meshops.Status` recognises one by its content (a timestamp and well-formed telemetry entries, whatever their number) and returns `ErrDisplaced`; the check asks once more, without resetting the route. That push's reading is lost: the repeater counts it as sent. A login can't tell: the companion reports a refusal (unless the low byte of the push's timestamp is zero, when it reports a success). The relay records it as refused. A caller that holds a subscription to the repeater through that node must not take one refusal as final.
- **Roles.** A login reports the repeater's ACL role for the node: 0 guest, 1 read-only, 2 read-write, 3 admin (the same in firmware 1.18 and 1.19). `Login.Access()` is `guest`, `read_only` (roles 1 and 2) or `admin`, stored as the share's `access`. The role is the node's, not only the password's: a node that once logged in with the admin password is saved by the repeater as an admin and stays one, across restarts, whatever shared password it uses later.
- **Package `meshops`** holds the companion operations (contacts, login, status, telemetry, subscribe, clock), usable over any transport; `meshops/meshsim` is a fake node with repeaters for tests. `Relay.Use` runs them under a lease, and `Relay.CheckRepeater` is the whole check.

### Listening (implementation)

With `Config.Listen` (`heard`, `pushes`; empty by default) the relay asks each bridge that offers it to pass along what its node does while nobody holds a lease: see [PROTOCOL.md](../PROTOCOL.md#listening-hellolisten-welcomelisten-heard). The relay keeps none of it. It hands each binary response (`Push`) and each batch of heard records (`Heard`) to the `Listener` the embedding program sets with `Relay.SetListener`, on the goroutine reading that bridge's socket and outside the relay's lock.

- **Attributed to the radio.** A push carries the gateway's pinned pubkey, and is taken only while the connected node is that one. A heard message names the node that heard (`node`), and is taken when that is the gateway's pinned one, also after the node has gone: the end of a stretch is sent after the link drops. Anything from another node is dropped.
- **Taken once.** `Listener.Heard` returns an error to refuse a batch; the relay acknowledges a heard message (`heard_ack`) only after the listener took it, and a listener that panics counts as refusing. Unacknowledged, the bridge sends it again about every 45 s. The relay remembers per gateway, for the last four bridge runs, the last `seq` taken, so a message sent again is not handed over twice (two bridges wrongly sharing a token each keep their place). That memory is the process's: after a relay restart a message can repeat, so store records keyed by `Heard.Pubkey`, `Boot`, `Seq` and `HeardRecord.Index` (its place in the bridge's message), not by time. While the listener is busy with a message, the same one arriving on a new session is left unanswered rather than handed over again.
- **Set the listener before serving.** With no listener a heard message is left unacknowledged and the bridge keeps it, up to its buffer; a push is dropped.
- **Keep `Heard` and `Push` quick.** They run on the goroutine that reads that bridge's socket, so nothing else from the bridge (a lease's frames included) is read until they return. Queue and return.
- **Times on the relay's clock.** A heard message's times are the bridge's; the relay moves them by its estimate of the difference (`Heard.Skew`), kept per bridge run (`Heard.Boot`) so that stretches which met end to end still do. The estimate is the smallest arrival-minus-send time seen. It is lowered at once when a message shows it a quarter second too high, and raised only when each of the last eight messages showed it a second too low (the clocks drifted; one message that was slow to arrive doesn't move it). At such a change one stretch overlaps the last or leaves a gap of that size; the first message of a run is the likeliest to be off, by however long it took to arrive, and the next prompt one corrects it. A message whose times don't hold together is dropped; a record the relay can't use is counted in `Lost`; a message that doesn't fit the type is dropped whole, and acknowledged if its `seq` can be read. A stretch claimed longer than seven days is cut to that, and records before the cut count as lost.
- **Pushes during a lease** reach the lease holder as always and are copied to the listener (`Push.Leased`).
- **Visible to admins.** `GET /gateways` shows `listening` per live session, `shares_messages` when the bridge's host lets it report public channels' messages, and `heard_channels`, the channels that session was asked for; the metrics count `pushes_total` and `heard_packets_total`.
- **Adverts and their senders.** A heard record of an advert carries `HeardPacket.Advert`, the advert's whole payload as the radio received it (key, timestamp, signature, and app data: the node's name and position if it gives one; 100 to 132 bytes), and `HeardPacket.Sender`, the announcing node's public key (64 hex characters). This comes with `heard` and needs no `HeardChannels`; older bridges send neither. The relay verifies before it hands the record on (`meshproto.VerifyHeardAdvert`): the payload hashes to the record's `Hash` and the signature is the key's own over every other byte. `Sender` is then read from `Advert`. A record that fails, or has a sender and no advert, is handed on without both and counted in `Heard.Unverified` and `heard_unverified_total`. An advert with bytes past 32 of app data, which the firmware would take though nothing signs them, is refused the same way: stock firmware sends none. You can run the same check again on what you stored.
- **Public channel messages.** `Config.HeardChannels` names the channels whose text messages bridges are asked to put in their records: `relay.PublicChannelName` (`"Public"`) or a hashtag name such as `"#fire"`, at most `relay.MaxHeardChannels` (16). Only names are sent; there is no way to give a key, so there is no way to ask for a private channel. **You choose the names, and that is the one judgment the protocol leaves to you.** `Public` is read by anyone with a radio. A hashtag channel is read by anyone who knows or can guess its name, but a group may still be using one as its private channel, and naming it here publishes what they say. Name only hashtag channels their users take as public. Each host sees the full list of names asked for in `meshbridge status`. A name that is neither kind is left out with a warning at startup (`relay.HeardChannelNames` says which are taken), and a bridge would ignore it anyway. It needs `heard` in `Config.Listen`. A record of such a message then carries `HeardPacket.Message` (`Channel`, `Sender`, `Text`, `SentAt`); every other record has none. It also carries `Message.Plain`, the message as it was on the air, decrypted. The relay verifies it against the record's `Hash` (`meshproto.VerifyHeardMessage`) and reads `Sender`, `Text` and `SentAt` from it itself, cleaned of control, format and separator characters (Unicode Cc, Cf, Zl, Zp). `Plain` is raw: it still holds whatever control or format characters the sender put in, so show `Sender` and `Text`, or clean `Plain` the same way (`meshproto.VerifyHeardMessage` returns it cleaned). The relay drops a message and keeps the record in three cases, counted apart: it doesn't verify (`Heard.Unverified`, `heard_unverified_total`); it verifies but is of a channel not asked that session for (`Heard.Unasked`, `heard_unasked_total`); it verifies but its `SentAt` is before 2020 or more than a day ahead of the relay's clock (`Heard.WrongClock`, `heard_wrong_clock_total`). Nodes with a clock never set exist on a real mesh, so watch the last one: for now their messages are dropped.
- **What a verified record proves, and how strongly.** The binding is the firmware's 8-byte packet hash, the one nodes themselves dedup on. To put other words under the hash of one given packet takes about 2^64 tries, under any of N packets already heard about 2^64/N, and whoever writes both texts can make two that share a hash in about 2^32. So gateways that report the same hash agree unless someone spent that work. If you need more, compare `Message.Plain` (or `Advert`) across the gateways that reported a hash: the relay checks each record alone and does not. An advert's `Sender` rests on its Ed25519 signature, not on the hash. Verification doesn't prove the packet was ever transmitted: a public channel's key is public, so anyone can make a valid packet for any text. A message or advert sender can be forged only by someone who could also have transmitted that packet on the air, or who spent the work above. The sender name inside a real message is still whatever its author typed.
- **Treat `Sender`, `Text` and `SentAt` as untrusted.** They are what a stranger typed on a radio. The sender name is unverified, and `SentAt` is the sender's clock or whatever the sender put there: order by `HeardPacket.At`, when the radio heard it. The relay never logs them and neither should the listener. Escape them wherever they are shown.
- **Hosts.** Turning `heard` on for a deployment makes every bridge with `share_heard` (the default) report, and naming channels makes every bridge with `share_messages` (the default) report those channels' messages. Tell hosts before turning either on, and before adding a channel: `meshbridge status` shows them the list.

### Channel checks (implementation)

`Relay.SendChannelCheck` has a gateway's node send one text message on a hashtag channel, under a lease, and returns the hash of the packet that carries it. Any radio that hears the message, by any path, reports that same hash in its heard records (`HeardPacket.Hash`), so a consumer can tell which radios a message from this one reached without anyone's message text being read. When to send, how often and what to make of the answers is the consumer's.

- **It transmits from a host's radio, and writes to it.** One flood packet per check, which repeaters carry on. Don't schedule checks on a deployment until its hosts have agreed to that.
- **A hashtag channel only.** Its key is the first 16 bytes of SHA-256 over the name (`meshproto.HashtagChannelKey`), so anyone who knows the name reads it. The text must hold nothing private; the node puts its own name in front.
- **The host's channels are never written.** The channel is looked for by key. A node whose host already has it (under any name) sends on it and is not written at all; such a node also receives the other gateways' checks as channel messages, by its host's own choice. Otherwise the channel goes into an empty slot (no name and an all-zero key) and the message is sent. With no empty slot the check fails with `ErrNoFreeChannel` and nothing is written or sent. A board with one slot holds only Public, so it never sends a check.
- **What happens to the channel afterwards is a choice, and both answers cost the host something** (`ChannelCheckRequest.KeepChannel`):
  - **Transient (the default, `false`).** Under the same lease the slot is written back to empty, so the channel is on the node only for its own send. Cost: two channel writes per check on a node that doesn't have the channel, and the firmware answers every `CMD_SET_CHANNEL` by deleting the node's channel file and writing all of it again (`saveChannels`). A node that resets or loses power in the middle of that can come back without its host's channels. At 4 checks a day that is 8 rewrites of the file a day; at 24, 48.
  - **Resident (`true`).** The channel is written once and left. Cost: one rewrite of the channel file for the write and one more the day the channel is removed (the caller decides whether to write it again if the host deletes it; SIERRA's relay does not); but a node that has the channel decrypts every check any other gateway sends on it into its 16-entry offline message queue, and tells the host's app a message is waiting. With N gateways sending `perDay` checks that is (N-1) x perDay messages a day into each host's queue: 36 a day at 10 gateways and 4 a day, which fills the queue twice over and can push out the host's own unread channel messages.
  - A node whose host already has the channel pays neither: nothing is written.
- `SlotHint` (the slot used last time) makes the lookup one read instead of a walk over up to 40 slots.
- **A channel left on a node is owed a removal, never forgotten.** `WillAdd` is called with the slot before the channel is written, so the caller can record the debt durably first. `DidAdd` is called once the node has answered the write and before the send, so the caller can record that the channel in that slot is confirmed ours; if it fails, the slot is emptied again and nothing is sent. The result has `ChannelLeft` and the slot whenever the channel is, or may be, still there: kept on request (`ChannelKept`), the slot could not be emptied, or the lease ended; the write and the owed removal are logged when they happen. `Relay.RemoveChannel` pays it later and transmits nothing. It empties the slot only if the gateway still has that node (`ErrWrongNode` otherwise: on another radio the same channel in the same slot would be its host's own), the slot still holds the channel's key, and the write was `Confirmed` (the node answered OK, `ChannelAdded`). What a confirmed removal cannot rule out: a host who deleted our channel and added the same hashtag channel again in the same slot has a channel that reads exactly like ours, and a `Confirmed` removal clears it. The caller narrows that window by not asking for a confirmed removal when it has not seen the channel in place recently. A write that was never answered is resolved by reading only: if the slot holds the channel it is left alone (`Present`), because nothing tells that write from one the host made since. Only the node's "no such slot" answer counts as "not there"; any other refusal leaves the removal owed.
- **The hash is worked out, not read back.** The node answers a send with OK and nothing else, so the relay builds the packet the firmware will (`meshproto.GroupTextPayload`: the node's name from `SELF_INFO` byte for byte (`SelfInfo.RawName`, not the cleaned-up `Name`: the firmware cuts a name at 31 bytes even in the middle of a character), the timestamp given with the command, AES-128 per block, a 2-byte HMAC) and hashes it as the firmware does. The layout is read from MeshCore `companion-v1.19.0` and checked against vectors worked out with other tools; it has not been tried on a radio. If a firmware builds the packet differently, every receiver reads as not having heard, so try one check by hand against real radios before trusting the results, and have the consumer notice a sender nobody ever hears.
- **`SentAt` is read just before the send command**, after the channel work.
- **On every error the hash is empty and `SentAt` zero**: a check that might not have gone out is never reported as one that did. `MaybeSent` tells the two kinds of error apart: false means nothing was transmitted (busy, unavailable, no free slot, refused by the node); true means the send command had gone to the node when the lease ended or the answer didn't come, with `MaybeHash` and `MaybeSentAt` for a log line and for airtime bookkeeping only.
- `meshops` has the pieces (`Channels`, `EnsureChannelAt`, `ClearChannel`, `SendChannelText`); `meshops/meshsim` has channel slots, keeps the packets it "sent" (`Sent`) and the channel commands it got (`ChannelCommands`), and can lose a command or its answer (`Lose`, `Mute`).

### Pause (implementation)

`node_status` with `state: "paused"` ends any lease at once with `lease_ending` reason `host_paused` (`in_s: 0`), and new clients get `gateway_status` (carrying `until`) then `error` `node_paused`. The public status reports `node_state: "paused"` and `ready: false`. Leases are available again as soon as the bridge reports `connected`.

### Operational details

- **Proxy:** WebSocket upgrade must work through the existing reverse proxy. Idle timeout has to be well over 25 s (the ping interval). If the site is behind Cloudflare, WebSockets are supported there, with a ~100 s idle limit that the pings keep us under.
- **Limits:** Max binary message 512 bytes. Per-connection rate limit, for example 50 frames/s. Lock out repeated auth failures by source IP.
- **Restarts:** Bridges reconnect on their own with backoff. Leases don't survive a relay restart; clients reconnect.
- **Metrics:** gateways online, sessions, leases, frames/s, auth failures.

## Phase 2 (design for it, don't build yet): remote access from any MeshCore client

Goal: someone with the official MeshCore app or meshcore-cli can use a remote gateway as if it were their own companion radio. Those clients speak raw TCP to port 5000 with **no authentication**, so we can't just open a port.

Two options. Leave room for both in the design.

1. **Local shim (works with phase 1 as-is).** The bridge program has a client mode, `meshbridge connect <gateway>`. It listens on `127.0.0.1:5000` on the user's machine and tunnels to the client endpoint with their token. meshcore-cli and desktop apps connect to localhost. No relay changes needed.
2. **Pinned TCP lease (for phones).** An authenticated user requests a session through the API or the status page. The relay opens a TCP port from a small pool, for example 40000–40099. It accepts connections **only from the requester's current public IP**, allows one connection, closes after 10 min idle or 2 h max, and is fully audited. Before committing to this, check:
   - Can the data server expose a raw TCP port range? (Cloudflare's normal proxy doesn't carry raw TCP. It needs direct origin exposure or Cloudflare Spectrum.)
   - Does the official MeshCore app accept an arbitrary `host:port` for a TCP companion?

   Please report back on both questions.

## Phase 3 (later): polling and telemetry

The relay will run its own internal client that takes short leases to poll repeaters for status, telemetry, and neighbours, and stores the results. Build the lease manager so an internal client can hold a lease just like an external one, with a priority flag so polling can wait for a human session. Nothing else is needed for this now. (Built: an in-process holder implements `LeaseHolder`, takes the lease with `Acquire` at `PriorityBackground`, and sends frames with `Relay.Send`. sierra-data's `cmd/mesh-relay` runs the first such poller.)

## Acceptance tests for phase 1

1. A bridge with a valid token connects, sends `hello`, and gets `welcome`. The gateway shows online in `GET /gateways` within 2 s.
2. Bad token → 401. A valid token for a different gateway → 401, or 4002 after upgrade.
3. A second bridge with the same token takes over, and the first gets 4009.
4. A client with an admin token gets a lease and exchanges binary frames end to end with a fake node behind a test bridge. A second client gets 4029.
5. Lease idle timeout and admin preemption both send `lease_ending` and close cleanly.
6. A pubkey change marks the gateway `mismatch` and blocks leases until `accept-pubkey`, unless the host announced it first (`POST gateway/node`).
7. Kill the relay process: the data server's other endpoints are unaffected. After restart, the bridge is back online within its backoff window.
8. No payload bytes appear in logs at the default log level.

A fake bridge and fake node for testing will exist in the bridge repo (`meshbridge`). Until then, a small test client that speaks the protocol is enough.

## Open questions for you

- What stack does the data server use, and does the relay fit as a sibling service there?
- Where should gateway, token, and lease state live: the existing database or the relay's own store?
- The phase 2 feasibility questions above.

---

## Implementation (data server, 2026-11-04)

Phase 1 is built: `cmd/mesh-relay` (binary) and `internal/meshrelay` (package). The acceptance tests are `internal/meshrelay/relay_test.go`. They run a real HTTP server with a fake bridge and a fake echo node, and they cover tests 1–6 and 8, plus token rotation, deletion, revocation, frame limits, auth lockout, and restart.

### Answers to the open questions

- **Stack.** Go on prefab, like the Grid, but as a separate binary, image target (`docker build --target relay`) and process. `cmd/server` doesn't import the relay package, so a crash in one process can't take down the other. Prefab owns the relay's HTTP server, config, logging, errors and lifecycle: the relay is a prefab plugin, and the admin API runs on prefab JSON handlers. Prefab has no websocket support, so the two websocket endpoints are plain handlers on prefab's mux, built on gorilla/websocket. Prefab's gzip wrapper passes the connection hijack through, and the tests dial with `Accept-Encoding: gzip` to cover that.
- **State.** The relay has its own store, never `grid.db`: a SQLite file (`meshRelay.dbPath`; `PF__MESH_RELAY__DB_PATH=/data/relay.db` in the image) for local and self-hosted relays, or, for the hosted relay since 2026-11-13, a DynamoDB table (`relay/dynamostore`, `PF__MESH_RELAY__STORE=dynamodb`; [dynamodb.md](dynamodb.md)). The file holds gateways (bridge token hash, pinned or mismatched pubkey, last hello and stats, last seen), gateway events, client token hashes, and the lease audit log. Columns added to a table after its first release are added on open (`addedColumns` in `relay/store.go`), with defaults, so an older relay still reads and writes the file. It uses the TRUNCATE journal mode and takes an exclusive flock, the same as the grid store. During a rolling deploy, a second instance waits up to 90 s for the first to exit. A coordinated deploy can instead hand `relay.db` over explicitly: start the replacement with `--standby` and quiesce the old relay on its control port (8091) before activating the new one. See [deploy-handoff.md](deploy-handoff.md). A hosted relay can keep its state in DynamoDB instead (`relay/dynamostore`), with an instance lease in place of the flock; see [dynamodb.md](dynamodb.md).
- **Phase 2 feasibility:**
  - **Raw TCP port range.** An ALB carries only HTTP(S). An NLB listener covers one port, an NLB allows at most 50 listeners, and an ECS service can attach at most 5 target groups. Neither limit can be raised, so an NLB can't reach 40000–40099 on one service. Cloudflare's normal proxy doesn't carry raw TCP. Spectrum does, including port ranges, but only on the Enterprise plan as a paid add-on. The workable option is a Fargate task with a public IP and a security group that opens the range. Fargate can't hold an Elastic IP, so the task needs a DNS-only (grey-cloud) record that it updates on every start.
  - **The official app.** It has a Wi-Fi/TCP connection type, and guides tell users to type in the radio's IP. No source confirms that it accepts a hostname or a port other than 5000, or says which platforms support it. Someone needs to test this on iOS and Android before we commit to option 2. meshcore-cli does accept any host and port (`-t host -p port`), so option 1 (the local shim) works for meshcore-cli now.
  - **Recommendation.** Ship option 1 first. Treat option 2 as blocked until the app test is done.

### Decisions the spec left open

- **Admin bootstrap.** Bootstrap admins are listed in `meshRelay.admins` in `prefab.yaml` as a name plus the token's SHA-256. They exist so there's an admin before the clients table has any rows, and the API can't revoke them. Mint one with `make relay-token NAME=<you>`. It works the same way as push-ingest reporters: the token is printed once, only its hash is committed, and a malformed entry stops the relay at startup.
- **Configuration.** The rest of the config lives in `prefab.yaml` under `meshRelay:` too: port, db path, client IP header, lease, ping, rate and lockout timings, and the payload-debug list. Override any key with `PF__MESH_RELAY__*`. A misspelled override stops the relay at startup with a "did you mean" message.
- **API status codes.** The admin API is served through prefab JSON handlers, so a successful call returns 200, including creates and deletes. Errors use the `/api/v1` envelope `{code, codeName, message}` and map to 401, 403, 404, 409 or 429.
- **Roles on the API.** Every route needs `admin`, reads included (`GET /gateways`, `/gateways/<name>`, `/leases`, `/metrics`). Host tokens only take leases.
- **Leases need a verified node.** A lease is granted only when the node is `connected` and reports the pinned key. The first key is pinned when the relay first sees it, or at create time with `expected_pubkey`. A mismatch reported mid-lease ends the lease. If the node goes back to the pinned key, the mismatch clears on its own.
- **A bridge drop ends the lease** (`gateway_offline`). When a session is replaced (4009), the lease moves to the new session instead.
- **Preemption.** An admin connects with `?preempt=1`. The lease manager also has a `Priority` field, so the phase 3 poller (`PriorityBackground`) gives way to any human or agent session.
- **The rate limit throttles.** See the wire spec. Disconnecting would cut off a healthy bridge whenever its node dumps a contact list.
- **Auth lockout.** 10 failures from one IP within 10 min lock that IP out for 15 min (HTTP 429) on every relay route. Behind the proxy, set `meshRelay.clientIpHeader` to `X-Forwarded-For`. The relay image sets this by default. The relay uses the rightmost entry, which is the one the proxy appended. Without this setting, every client looks like the proxy and one bad bridge would lock everyone out.
- **Payload debug.** `meshRelay.debugPayloadGateways` logs frames as hex at debug level for the gateways listed. It's off by default, and the relay logs a warning at startup for each gateway listed.
- **Public status.** `GET /mesh/relay/api/status` needs no token and feeds the public site's `/relay` page. For each gateway it reports name, whether it's online, node state, whether a session could start now, whether one is in use and by what kind of client (never its name: a person's session, an admin's or a host's, shows as `operator` and an automated one as `agent`, so the page never says the host is on their own node), bridge version and link kind, and last seen. It never includes pubkeys, node names, notes, lease holder names, the bridge's OS, or link detail. Gateway names are public through it, so choose names that don't pinpoint a house.
- **Metrics.** `GET /mesh/relay/api/metrics` returns JSON counters, and the relay logs a `relay metrics` line every minute with per-minute rates.

### Deployment requirements

These apply wherever the relay runs.

- **Run it as its own process,** separate from the Grid server. If both run in one orchestration unit (one pod or task), make sure a relay failure can't stop or restart the Grid. In particular, don't let a failing relay health check mark the shared unit unhealthy.
- **Run exactly one instance.** Bridge sessions and leases live in memory, so two relays would split bridges from their clients.
- **Give it a store of its own**, never `grid.db`: persistent storage for `relay.db` (`PF__MESH_RELAY__DB_PATH`), or a DynamoDB table (`PF__MESH_RELAY__STORE=dynamodb`, `PF__MESH_RELAY__DYNAMODB__TABLE`; the hosted relay runs this way, with no file system at all, and a rolling deploy with minimum healthy 0 so the previous task releases its instance lease first).
- **Route `/mesh/relay` and `/mesh/relay/*` to the relay** at the reverse proxy, without stripping the prefix. The proxy must support WebSocket upgrades and have an idle timeout well over the 25 s ping interval.
- **Set `meshRelay.clientIpHeader`** to the header your proxy uses to pass the client IP. `X-Forwarded-For` (rightmost entry) is the image default.
- **Health endpoint:** `/mesh/relay/healthz`.
- **Set `PF__MESH_RELAY__SECRET_KEY`** (32 random bytes, base64: `openssl rand -base64 32`) to turn on shared repeaters. Keep it stable: a new key makes every stored repeater password unreadable, and they must be shared again.
- **Commit at least one admin hash** to `meshRelay.admins` (`make relay-token NAME=<you>`) before the first deploy. Then create gateways with `POST /mesh/relay/api/gateways` and hand each bridge token to its host.

`make ecs-deploy` always builds and pushes both images, then waits for the AWS
coordinator to hand database ownership and traffic to the replacement task
(see the README). AWS credentials and this repository are sufficient.
