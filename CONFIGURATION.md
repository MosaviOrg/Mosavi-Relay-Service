# Configuration reference

Every setting the relay reads, with its default. Settings are environment variables read once at startup; the few that
also have a command-line flag are marked. A flag given on the command line wins over its environment variable. Switches
documented as `on` / `off` accept exactly those words unless the row says otherwise; an invalid value falls back to the
default (except `NOSTR_RELAY_FANOUT_MODE`, which stops the relay).

## Network isolation (the security boundary)

The relay does not verify who is calling. It takes the requester's identity from the `pubkey` header (WebSocket
upgrade, HTTP `/query`) exactly as sent; the gateway sets this header after verifying the client's signature. Anyone who
can reach the relay port directly can therefore claim any pubkey, or send no header and be treated as a request
without identity. The query policy, scope rule and exposure rewrite below limit what a request may ask for; they do
not authenticate the requester.

The control is network isolation: only the gateway and internal services may reach the relay. The relay listens on
`127.0.0.1:7447` by default; when the gateway or the services run on other hosts, bind `-addr` to a private address
that only they can reach, never to a public interface. Let clients reach nothing but the gateway, and do not route the
operator endpoints (`/internal/v1/*`, `/query/config`, `/reload`, `/info`) through it.

## Server and storage

| Variable | Flag | Default | Description |
|---|---|---|---|
| (none) | `-addr` | `127.0.0.1:7447` | Listen address. Loopback by default; see [Network isolation](#network-isolation-the-security-boundary) before binding another address. |
| `DRIVER` | `-driver` | `postgresql` | Storage backend: `postgresql`, `sqlite3`, `mysql` or `opensearch`. |
| `DATABASE_URL` | `-database` | `nostr-relay.sqlite` | Connection string of the backend (a URL for `opensearch`). The default only suits `sqlite3`: with no environment at all the relay does not start, because the PostgreSQL driver rejects it. Set both `DRIVER` and `DATABASE_URL`. Like `RO_DATABASE_URL` and `BOT_PRIVATE_KEY`, it is read from the environment after the command line, so the usage text (`-h`, a mistyped flag) never prints it. |
| `RO_DATABASE_URL` | `-ro-database` | (empty) | PostgreSQL only: read-only replica used for queries. No DDL is run on it. |
| `SERVICE_URL` | `-service-url` | (empty) | Public WebSocket URL of the relay. Used to check the `relay` tag of NIP-42 AUTH events (see `NOSTR_RELAY_AUTH_RELAY_HOSTS`). |
| (none) | `-version` | | Print the version and exit. |
| `RELAY_DB_FILTER_TIMEOUT` | | `8` | Timeout in seconds of the database query of one REQ filter. |
| `RELAY_DB_MAX_CONCURRENCY` | | `32` | Maximum number of database queries of REQ filters, COUNT filters (WebSocket and `/internal/v1/count`) and HTTP `/query` filters running at the same time. An HTTP filter keeps its slot while its events are read; one HTTP request holds at most `NOSTR_RELAY_HTTP_FILTER_CONCURRENCY` slots; a filter that gets no slot before the request timeout is reported in `failed_filters`. The filters of one COUNT are counted one after the other (one slot). |
| `ENABLE_QUERY_COMPARISON` | | (off) | `true`: PostgreSQL runs both the current and the previous query for kind-1059 filters with a `#k` tag and logs differences. Diagnostic only. |
| `USE_OLD_QUERY` | | (off) | `true`: with `ENABLE_QUERY_COMPARISON`, return the result of the previous query instead of the current one. |

## Limits per connection and request

One client cannot make the relay read, hold or run more than these limits. The defaults are far above what the clients
send (messages of tens of kilobytes, EVENTS batches of two events, a few subscriptions per connection, at most about 40
filters per HTTP `/query` request). Invalid, zero or negative values keep the default. The NIP-11 document advertises
the WebSocket limits (`max_message_length`, `max_content_length`, `max_subscriptions`, `max_subid_length`,
`max_filters`).

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_WS_MAX_MESSAGE_BYTES` | `16777216` (16 MiB) | Largest WebSocket message. A larger one closes the connection with status 1009 (message too big). Also the body limit of `/internal/v1/events` and `/internal/v1/events/batch` (413 above it). |
| `NOSTR_RELAY_MAX_BATCH_EVENTS` | `100` | Events in one `EVENTS` batch (WebSocket and `/internal/v1/events/batch`). A larger batch is refused as a whole before any event is checked: `OK false`, `invalid: too many events in one batch (<n>, max <max>)`. |
| `NOSTR_RELAY_MAX_SUBSCRIPTIONS` | `50` | Open subscriptions per WebSocket connection. A `REQ` for a new subscription id beyond it gets `CLOSED` with `blocked: too many subscriptions on this connection (max <max>); close one first`; a `REQ` that reuses an open id replaces it and is not counted. |
| `NOSTR_RELAY_MAX_SUBID_LENGTH` | `100` | Length of a subscription id (`REQ`, `COUNT`); a longer one gets `CLOSED` with `invalid: subscription id too long`. |
| `NOSTR_RELAY_HTTP_MAX_BODY_BYTES` | `4194304` (4 MiB) | Body of an HTTP `/query` request (`code: -1`, `request body too large (max <n> bytes)` above it), and of `/internal/v1/count` and `/internal/v1/req-accept` (413). |
| `NOSTR_RELAY_HTTP_MAX_FILTERS` | `100` | Filters in one HTTP `/query` request (`code: -1`, `too many filters: <n> > <max>`). `POST /query/config` (`max_filters`) changes it at runtime; `0` there lifts the limit. `REQ` and `COUNT` over the WebSocket allow 30 filters (NIP-11 `max_filters`). |
| `NOSTR_RELAY_HTTP_FILTER_CONCURRENCY` | `4` | Filters of one HTTP `/query` request read from the database at the same time, i.e. the `RELAY_DB_MAX_CONCURRENCY` slots one request can hold, so that one request with many filters cannot keep `REQ` and `COUNT` waiting. The other filters wait for their turn within the request timeout (none is refused). Raise it for lower latency of large requests if the database has the capacity; keep it well below `RELAY_DB_MAX_CONCURRENCY`. |

## NIP-11 information document

`GET /` with `Accept: application/nostr+json` returns the NIP-11 document. Its text fields can be set with
`NOSTR_RELAY_<FIELD>`, the field name upper-cased without separators: `NOSTR_RELAY_NAME` (default `nostr-relay`),
`NOSTR_RELAY_DESCRIPTION`, `NOSTR_RELAY_PUBKEY`, `NOSTR_RELAY_CONTACT`, `NOSTR_RELAY_ICON`, `NOSTR_RELAY_BANNER`,
`NOSTR_RELAY_POSTINGPOLICY`, `NOSTR_RELAY_PAYMENTSURL`. They are read once at startup; a malformed value stops the relay
at startup.

## Authentication and access

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_AUTH_RELAY_HOSTS` | (empty) | NIP-42 AUTH: comma-separated host names (`*.example.com` for subdomains; a wildcard over a public suffix such as `*.co.jp` is rejected) accepted in the AUTH event's `relay` tag (ws / wss, any path). Unset: the tag must equal `SERVICE_URL`; with both unset every AUTH is refused. A missing or empty `relay` tag is always refused. |
| `NOSTR_RELAY_INTERNAL_SECRET` | (empty) | Shared secret (`X-Internal-Secret` header) for `/internal/v1/*`, `GET /reload`, `GET`/`POST /query/config` (read / change the HTTP query limits at runtime) and `GET /info` (version, stored event count, open database connections). Unset: `/internal/v1/*` is not registered and `/reload`, `/query/config`, `/info` always answer 403. |
| `NOSTR_RELAY_BLOCKED_PUBKEYS` | (empty) | Comma-separated 64-character hex pubkeys, merged with the database `blocklist` table. Blocked pubkeys cannot AUTH, publish or query. Malformed entries are logged and ignored. |

## Group management

The relay processes the legacy group management events (kinds 3046, 3047, 20041, 20042, 39304) only when
`BOT_PRIVATE_KEY` is set; otherwise it stores them without acting on them. These events only change groups that
already exist in the relay's group management tables. The sender must hold a role in that group: admin for a 3046
member update and 20041, owner for a 3046 admin-key update or disband, admin or owner for 20042, member for 3047 and
39304. An event for a group id without admin rows is refused (no event creates a group; groups are created by the
group service), and a failed lookup refuses the event. A 3047 addition must name the group's current gen key, which
the sending member holds; the added members get that key with its time (the `createdAt` in the content is ignored),
so an addition never changes which gen key is current. The `createdAt` of a 3046 update is the order of the group's
gen keys and admin keys; one more than 10 minutes ahead of the relay's clock is replaced by the time the relay
received the event, and rows stored earlier with such a time are set back to the time they were written before the
next update is applied. A 3047 addition to a group that requires join approval is refused, and so is one whose join
approval setting cannot be read. The 3046, 3047, 20041 and 20042 events of one group are applied one at a time (a
PostgreSQL advisory lock per group, held until the event's transaction ends): a 3047 sent while a 3046 rotation or a 20042 change of the same group
is being applied waits for it and is then checked against its result. An `EVENTS` batch carrying events of several
groups can, in rare cases, deadlock with another such batch; PostgreSQL then fails one of the two batches as a whole.

| Variable | Flag | Default | Description |
|---|---|---|---|
| `BOT_PRIVATE_KEY` | `-bot-private-key` | (empty) | Hex private key of the group bot (64 hex characters, a valid secp256k1 key; anything else stops the relay at start-up). Needed to process group management events (PostgreSQL only); its pubkey is also treated as a service pubkey by the scope rule. Prefer the variable over the flag, which shows in the process list. |
| `GROUP_MGMT_SCHEMA` | `-group-mgmt-schema` | `moss_api` | PostgreSQL schema of the relay's group management tables. |
| `RELAY_GROUP_SCHEMA` | | | Used when `GROUP_MGMT_SCHEMA` is not set. |

## Cross-instance fanout (Redis)

With several relay instances, an event stored by one instance is forwarded to the clients of the others through Redis.
Other services can publish events the same way.

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_REDIS_ADDR` | (empty) | `host:port` of Redis. Empty: no fanout; the kind-0 budget and the scope invalidation bus then work per instance or not at all (see below). |
| `NOSTR_RELAY_FANOUT_MODE` | `pubsub` | `pubsub` (Pub/Sub only), `dual` (publish to Pub/Sub and the stream, read Pub/Sub), `migrate` (publish to both, read the stream), `stream` (stream only). Move one step at a time when changing it during a rolling restart. Any other value stops the relay. In `pubsub` / `dual` a failed first ping switches fanout off until restart; the stream modes keep retrying. |
| `NOSTR_RELAY_REDIS_CHANNEL` | `nostr-relay:events` | Pub/Sub channel. |
| `NOSTR_RELAY_STREAM_NAME` | `nostr:events` | Redis stream. |
| `NOSTR_RELAY_STREAM_MAXLEN` | `20000` | Approximate maximum stream length (the replay window after a reconnect). |
| `NOSTR_RELAY_INSTANCE_ID` | random | Identifies this instance's own messages, which it ignores. |
| `NOSTR_RELAY_REDIS_USERNAME`, `NOSTR_RELAY_REDIS_PASSWORD` | (empty) | Redis ACL user and password. |
| `NOSTR_RELAY_REDIS_DB` | `0` | Redis database. |
| `NOSTR_RELAY_REDIS_TLS` | (off) | `1`, `true` or `yes`: connect with TLS. |
| `NOSTR_RELAY_REDIS_TLS_SKIP_VERIFY` | (off) | `1`, `true` or `yes`: do not verify the server certificate. |
| `NOSTR_RELAY_REDIS_CA` | (empty) | Path of a PEM file with the CA certificates to trust. |
| `NOSTR_RELAY_REDIS_DIAL_TIMEOUT_MS`, `NOSTR_RELAY_REDIS_RW_TIMEOUT_MS`, `NOSTR_RELAY_REDIS_OP_TIMEOUT_MS` | `5000` each | Connect, read / write and per-operation timeouts. |
| `NOSTR_RELAY_INJECT_TTL_SECS` | `10` | Events from other instances that wait longer than this for delivery to local clients are dropped. |
| `NOSTR_RELAY_INJECT_QUEUE_CAP`, `NOSTR_RELAY_INJECT_CH_CAP` | `4096`, `1024` | Buffer sizes of the incoming fanout queue. |

## Query policy

Decides whether REQ, COUNT and HTTP `/query` filters are served. The blocklist is always enforced. The other rules
(no `search`; a filter needs `ids`, or `kinds` plus an anchor such as `authors` or a `#p` / `#e` / `#i` / `#d` tag; a
kind-0 profile budget per requesting pubkey) follow the mode.

A request without identity (no NIP-42 AUTH and no `pubkey` header, e.g. an internal service connected to the relay
port) has no membership set and no budget of its own. `NOSTR_RELAY_ANON_QUERY_MODE` applies the strictest rule to it:
only fetch by event id and kind-0 profile filters are in scope (log rule `scope-anonymous`), and kind-0 is charged to
one budget shared by all such requests (log rule `kind0-anonymous`). It takes effect on its own: a request without
identity is judged by all the rules above in the stricter of `NOSTR_RELAY_QUERY_POLICY_MODE` and
`NOSTR_RELAY_ANON_QUERY_MODE`, so `enforce` rejects such requests even while the query policy is `shadow` or `off`.
This rule limits what an anonymous request may read; it is not a security boundary, because a direct caller can send
any `pubkey` header (see [Network isolation](#network-isolation-the-security-boundary)).

The decisions are counted once a minute in the `policy_stats` log line (key `query_policy.<action>.<rule>`, e.g.
`query_policy.shadow.scope-p`); each single decision is logged at `debug` (see [Logging](#logging)). An invalid value
of a mode switch (`NOSTR_RELAY_QUERY_POLICY_MODE`, `NOSTR_RELAY_ANON_QUERY_MODE`, `NOSTR_RELAY_SCOPE_MODE`) falls back
to `shadow` with a warning.

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_QUERY_POLICY_MODE` | `shadow` | `off`, `shadow` (log what would be rejected, serve it) or `enforce`. |
| `NOSTR_RELAY_KIND0_LIMIT_PER_PUBKEY` | `1000` | Kind-0 authors one pubkey may request per window (0 = no budget). Counted in Redis when `NOSTR_RELAY_REDIS_ADDR` is set, otherwise per instance. |
| `NOSTR_RELAY_KIND0_WINDOW_SECS` | `60` | Budget window. |
| `NOSTR_RELAY_KIND0_MAX_AUTHORS_PER_FILTER` | `500` | Maximum authors in one kind-0 filter (0 = no limit). |
| `NOSTR_RELAY_KIND0_REDIS_TIMEOUT_MS` | `200` | Timeout of the Redis counter; on error the local counter is used. |
| `NOSTR_RELAY_ANON_QUERY_MODE` | `shadow` | Requests without identity: `off` (no scope check and no budget for them), `shadow` (log what would be rejected, serve it) or `enforce` (reject). Independent of `NOSTR_RELAY_QUERY_POLICY_MODE`: requests without identity run in the stricter of the two modes. Set `enforce` once the shadow logs show no legitimate caller without identity that needs more than fetch by id and kind-0 profiles. |
| `NOSTR_RELAY_KIND0_LIMIT_ANON` | `1000` | Kind-0 authors all requests without identity may request together per window (0 = no budget). |

## Scope rule

A query must be about the requester: their own events, events addressed to them, and events of the groups and
channels they belong to. Membership is read from the group and channel tables (PostgreSQL) and cached per pubkey.

A filter is limited to the requester by `authors` equal to the requester, by `#p` values that are all the requester,
their group keys, groups or channels, or by `#d` values that are all the requester. Other `authors` need such a `#p`.
A filter limited by none of these is anchored only by `#e`, `#i` or other tags (an event id, a conversation id that
anyone can compute from two public keys, an id written under another tag name), or by nothing. In `enforce` such a
filter is narrowed: it is served with `#p` set to the requester, for the stored events and the live subscription
alike, so it returns only events addressed to the requester (log rule `scope-narrow`; `shadow` logs the filters it
would narrow). The internal `req-accept` API returns the narrowed filters to the gateway (`rewritten`).

The scope rule only judges requests when `NOSTR_RELAY_QUERY_POLICY_MODE` is `enforce` as well; with the query policy in
`shadow` its hits are only logged.

When membership cannot be determined, the filters that need it are not served as if the requester's set were known.
This happens when a membership table does not exist (yet) or the lookup fails. Such a filter is a `scope-unavailable`
hit: `enforce` refuses it (`blocked: filter not accepted`), `shadow` logs it. Filters that need no membership (own
events, fetch by id, kind-0 profiles, narrowed filters) and `#p` values found in the tables that could be read are
served as usual.

A missing table is logged once (`scope source table missing; source skipped and retried later`), tried again at most
every 30 seconds, and logged again when it is found (`scope source table available again`). A membership set read
while a table was missing is read again after 30 seconds instead of `NOSTR_RELAY_SCOPE_CACHE_SECS`. So when the relay
starts before the group or channel service has created its tables, group or channel queries are refused for up to
about 30 seconds after the tables appear, and then served without a restart. A table that never appears (for example
a deployment without the channel service) keeps every set incomplete: sets are then read every 30 seconds, and the
exposure rewrite treats them as unavailable. While the set of a pubkey is still loading for the first time the request
is not judged; see `NOSTR_RELAY_SCOPE_SYNC_WAIT`.

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_SCOPE_MODE` | `shadow` | `off`, `shadow` or `enforce`. |
| `NOSTR_RELAY_SERVICE_PUBKEYS` | (empty) | Comma-separated pubkeys of server-side publishers. A filter whose authors are all service pubkeys must name its recipients with `#p`. Their channel messages are not checked by the channel send permission check. |
| `NOSTR_RELAY_SCOPE_OBSERVE_KINDS` | `1059,1004,1405,32042,5` | Kinds whose violations are only logged, never rejected. Set it to an empty value for none. |
| `NOSTR_RELAY_GROUP_SERVICE_SCHEMA` | `mosavi_group` | Schema of the group service's tables. |
| `NOSTR_RELAY_CHANNEL_SCHEMA` | `mosavi_channel` | Schema of the channel service's tables. |
| `NOSTR_RELAY_SCOPE_DB_TIMEOUT_MS` | `5000` | Timeout of one membership lookup. |
| `NOSTR_RELAY_SCOPE_CACHE_SECS` | `300` | Lifetime of a cached membership set. |
| `NOSTR_RELAY_SCOPE_REFRESH_SECS` | `1` | A `#p` value missing from a set older than this triggers an inline reload. |
| `NOSTR_RELAY_SCOPE_SYNC_WAIT` | `off` | `on`: the first request of a pubkey waits for its membership set instead of passing unchecked. A failed load is then a `scope-unavailable` hit; a wait that runs out still passes unchecked. |
| `NOSTR_RELAY_SCOPE_SYNC_WAIT_MS` | `1500` | Maximum wait (at most 5000). |
| `NOSTR_RELAY_SCOPE_INVAL` | `off` | `on` (needs Redis): membership writers publish changes on a Pub/Sub topic and every instance marks the affected cache entries stale. |
| `NOSTR_RELAY_SCOPE_INVAL_TOPIC` | `nostr-relay:scope-inval:v1` | Topic of the invalidation messages. |
| `NOSTR_RELAY_SCOPE_INVAL_MAX_LOADS` | `8` | Maximum concurrent reloads per instance. |
| `NOSTR_RELAY_SCOPE_INVAL_LAG_GUARD_MS` | `40` | Delay before a reload, so a lagging read replica does not return the old rows. |
| `NOSTR_RELAY_SCOPE_LEFT_SHADOW` | `off` | `on`: log requests that pass only because of groups the requester left or channels that were dissolved. Never changes a decision. |

## Exposure rewrite

Narrows accepted requests to what concerns the requester, both for stored events and for the live subscription.

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_EXPOSURE_MODE` | `off` | `off`, `shadow` (compute and log, serve the original filters) or `enforce`. |
| `NOSTR_RELAY_EXPOSURE_RULES` | (empty) | Comma-separated rules applied in `enforce` mode: `i`, `e` (filters anchored by `#i`, or only by `#e`, are limited to the requester; with `NOSTR_RELAY_SCOPE_MODE=enforce` the scope rule already narrows those without `#p`), `observe` (observe-kind filters), `ids` (events returned for `ids` filters must concern the requester). Rules not listed stay in shadow. |
| `NOSTR_RELAY_EXPOSURE_OBSERVE_KINDS` | (empty) | The `observe` rule is enforced only for filters whose kinds are all listed. |
| `NOSTR_RELAY_EXPOSURE_I_EXEMPT_KINDS` | (empty) | The `i` rule is skipped for filters whose kinds are all listed. |
| `NOSTR_RELAY_EXPOSURE_UNKNOWN_1059` | `on` | `on`: for kind 1059, `#p` values that are not group, group key or channel ids (one-time recipient keys) are kept. |
| `NOSTR_RELAY_EXPOSURE_UNKNOWN_TOTAL_MS` | `1000` | Total time per request for those lookups. |
| `NOSTR_RELAY_EXPOSURE_ON_SCOPE_ERROR` | `open` | When the membership set is unavailable (not loaded, the lookup failed, or a membership table is missing): `open` skips the rules that need it, `self` limits the request to the requester. |

## Channel send permission

Checks every channel message (kind 4001) before it is stored, on every write path (WebSocket `EVENT` and `EVENTS`,
and `/internal/v1/*`): the relay asks the channel service (`GET /internal/v1/channels/<channel>/send-permission?pubkey=<author>`)
whether the author may post in each channel named in a `p` tag. A muted, blacklisted or non-member author, or a
dissolved channel, is answered with `OK false` and `blocked: <reason>` and the event is neither stored nor
forwarded; in an `EVENTS` batch only that event is refused. A `p` value that is not a lower-case 64-character hex
id is refused without asking (`blocked: invalid channel id`). Kind 4001 events without a `p` tag are not checked.
Authors listed in `NOSTR_RELAY_SERVICE_PUBKEYS`, the key of `BOT_PRIVATE_KEY` and the authors listed below are not
checked; the channel service publishes its own notices as kind 4001 events signed with its key
(`MosaviEventNsec`), so that key must be listed. Any answer of the channel service other than an allow (a denial,
an error code, a 4xx status) refuses the message. After 5 consecutive calls without a usable answer (no connection,
timeout, 5xx status, unparsable body) the relay stops asking for 30 seconds (then one call decides); during that time
`ON_ERROR` applies. A channel message that is already stored (a resend, for example after a lost `OK`) is not checked
again: the relay looks its id up first and answers `OK true` with `duplicate: event already exists`, without storing,
forwarding or processing it again. So a message that others already received is not refused because its author lost
the permission since or the channel service is unavailable, and resending a stored message does not push it out again.

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_CHANNEL_SEND_PERM_MODE` | `enforce` when `NOSTR_RELAY_CHANNEL_SEND_PERM_URL` is set, otherwise `off` | `off`, `shadow` (ask and log what would be refused, refuse nothing) or `enforce`. Unset with no URL, or `off`, logs a startup warning: channel messages are then not checked at all, so muted, blacklisted and non-member users can post in any channel (ws-gateway does not check `EVENTS` batch frames). An unrecognised value is treated as unset (a warning is logged), so a typo cannot turn the check off. `shadow` / `enforce` without `NOSTR_RELAY_CHANNEL_SEND_PERM_URL` is treated as `off` (a warning is logged). |
| `NOSTR_RELAY_CHANNEL_SEND_PERM_URL` | (empty) | Base URL of the channel service, for example `http://127.0.0.1:8200`. **Required for any deployment with channels**: setting it turns the check on (`enforce`) unless the mode says otherwise. |
| `NOSTR_RELAY_CHANNEL_SEND_PERM_TIMEOUT` | `1s` | Timeout of one call (a Go duration such as `500ms`). |
| `NOSTR_RELAY_CHANNEL_SEND_PERM_ON_ERROR` | `deny` | What `enforce` does when the channel service cannot answer (no connection, timeout, 5xx status, unparsable body, and while the relay has stopped asking): `deny` refuses the message with `blocked: channel permission check unavailable`; `allow` lets it through unchecked, so a channel service outage turns the check off. |
| `NOSTR_RELAY_CHANNEL_SEND_PERM_EXEMPT_PUBKEYS` | (empty) | Comma-separated hex pubkeys whose channel messages are not checked. **Must include the public key of the channel service's `MosaviEventNsec`**: the service publishes its own notices (gray-text system messages) as kind 4001 events signed with that key, and they are refused once the check is on. When the check is on and both this and `NOSTR_RELAY_SERVICE_PUBKEYS` are empty, a warning is logged at startup (the `BOT_PRIVATE_KEY` key, exempt automatically, does not count). |

## WebSocket runtime and shutdown

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_WS_READ_DECOUPLE` | `off` | `on` (also `1`, `true`, `yes`): read WebSocket frames in a separate goroutine with a bounded queue. |
| `NOSTR_RELAY_WS_QUEUE_MAX` | `64` | Queued messages per connection. |
| `NOSTR_RELAY_WS_QUEUE_MAX_BYTES` | `4194304` | Queued bytes per connection. |
| `NOSTR_RELAY_WS_MAX_MESSAGE_BYTES` | `16777216` | The WebSocket read limit, with and without decoupling (see [Limits](#limits-per-connection-and-request)). |
| `NOSTR_RELAY_WS_OVERFLOW_DISCONNECT_PER_MIN` | `600` | Connections closed for queue overflow per minute (0 = never). |
| `NOSTR_RELAY_GRACEFUL_SHUTDOWN` | `off` | `on` (also `1`, `true`, `yes`): on SIGTERM / SIGINT close the WebSockets in batches before exiting. Off: the signal ends the process at once. |
| `NOSTR_RELAY_GRACEFUL_SHUTDOWN_WINDOW_SEC` | `20` | Time over which the connections are closed. Keep it below the stop timeout of your process manager. |
| `NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES` | `10` | Number of batches. |

### Draining behind an AWS load balancer (ECS)

On Amazon ECS behind an Application Load Balancer, the relay can start closing its WebSockets as soon as its target
starts draining, instead of at SIGTERM. It polls `DescribeTargetHealth` with the default AWS credentials (the task
role needs `elasticloadbalancing:DescribeTargetHealth`).

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RELAY_DRAIN_ON_ECS_STOP` | `off` | `off`, `observe` (log the target state only) or `on`. |
| `NOSTR_RELAY_DRAIN_TARGET_GROUP_ARN` | (empty) | Target group of the relay. Unset: the poller does not start. |
| `NOSTR_RELAY_DRAIN_TARGET_PORT` | `0` | Target port (0 = the listen port). |
| `NOSTR_RELAY_DRAIN_POLL_MS` | `5000` | Poll interval (at least 1000). |
| `NOSTR_RELAY_DRAIN_WINDOW_SEC` | `60` | Time over which the connections are closed. Keep it below the target group's deregistration delay. |
| `ECS_CONTAINER_METADATA_URI_V4` | set by ECS | Used to find the task's own IP address. |

## Logging

The relay writes JSON lines to stderr.

| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. An invalid value keeps `info` (with a warning). |

What each level carries:

- `error`: server faults that need an operator (database or Redis failures, failed startup, recovered panics with
  their stack). Repeated failures during an outage are rate-limited and carry a `suppressed` count.
- `warn`: degraded but running (Redis publish failing, channel service unavailable, a scope load timing out, a
  misconfiguration that falls back to a default, events dropped by the fanout queue). Also rate-limited.
- `info`: startup configuration, one line per WebSocket connection and disconnection, one line per applied group
  management event, refused requests (at most one line per minute per rule and pubkey), slow requests (over 3
  seconds), and once a minute the counters `policy_stats` (decisions of the query policy, scope rule, exposure rewrite,
  blocklist and channel send permission, keyed `<area>.<action>.<rule>`; the line is `warn` when one refusal rule
  refused 600 requests or more in the minute), `[fanout-metrics]` (every 30 seconds, only when something happened;
  `warn` when publishes failed or events were dropped) and `scope_inval_stats`.
- `debug`: one line per request and per message: REQ and HTTP `/query` timings, every policy decision the counters
  sum up (in `shadow` mode the lines that say what `enforce` would refuse), refused events, per-member group
  management steps.

User public keys are logged shortened (first and last four characters). Client IP addresses, keys, signatures, event
content and credentials are not logged; database, Redis and HTTP error texts are logged without addresses or
connection parameters.

## Diagnostics

| Variable | Default | Description |
|---|---|---|
| `NOSTR_RESOURCE_MONITOR_LOG` | (off) | `verbose`, `debug`, `on`, `1` or `true`: resource metrics once a minute (`info`) and connection / subscription traces (`debug`, so also set `LOG_LEVEL=debug`). Memory leak warnings and orphan subscriptions are logged (`warn`) without it. |
| `EVENTSTORE_SQL_LOG` | (off) | `verbose`, `debug`, `on`, `1` or `true`: the storage library (Mosavi-Eventstore) writes every SQL statement it runs at `debug`, with placeholders and the parameter count only, never the values. Also set `LOG_LEVEL=debug`; at the default level nothing is written. |
| `ENABLE_PPROF` | `no` | `yes`: serve Go `net/http/pprof` on `127.0.0.1:6060` (loopback only). |
