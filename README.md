# Mosavi-Relay-Service

A [Nostr](https://nostr.com/) relay built on the [relayer](relayer/) framework with an [eventstore](https://github.com/MosaviOrg/Mosavi-Eventstore) storage backend. PostgreSQL is the primary supported backend; SQLite, MySQL, and OpenSearch backends are also available.

Forked from [mattn/nostr-relay](https://github.com/mattn/nostr-relay).

## Build and run locally

```
$ go build -o nostr-relay .
$ DRIVER=sqlite3 DATABASE_URL=nostr-relay.sqlite ./nostr-relay
```

The SQLite backend needs cgo (a C compiler). Always set both `DRIVER` and `DATABASE_URL`: their defaults (`postgresql`
and `nostr-relay.sqlite`) do not fit together, so the relay does not start without them.

The relay listens on `127.0.0.1:7447` by default (`-addr` flag; see [Network isolation](#network-isolation) before
binding another address). Verify it is running:

```
$ curl -H 'Accept: application/nostr+json' http://localhost:7447
```

`./nostr-relay -version` prints the version.

## Configuration

The relay is configured through environment variables; six of them also have a command-line flag, which wins when
both are given. The main settings:

| Variable | Flag | Default | Description |
|---|---|---|---|
| `DRIVER` | `-driver` | `postgresql` | Storage backend: `postgresql`, `sqlite3`, `mysql`, `opensearch` |
| `DATABASE_URL` | `-database` | `nostr-relay.sqlite` | Connection string for the selected backend |
| `RO_DATABASE_URL` | `-ro-database` | (empty) | Optional read-only replica connection string (postgresql) |
| `SERVICE_URL` | `-service-url` | (empty) | Public WebSocket URL of the relay |
| `BOT_PRIVATE_KEY` | `-bot-private-key` | (empty) | Group bot key (64 hex characters; an invalid key stops the relay at start-up); group management events are processed only when it is set (postgresql) |
| `GROUP_MGMT_SCHEMA` (or `RELAY_GROUP_SCHEMA`) | `-group-mgmt-schema` | `moss_api` | PostgreSQL schema of the group management tables |
| `NOSTR_RELAY_AUTH_RELAY_HOSTS` | | (empty) | NIP-42 AUTH: comma-separated hostnames (`*.example.com` for subdomains; a wildcard over a public suffix such as `*.men` or `*.co.jp` is rejected) accepted in the AUTH event's `relay` tag (ws/wss, any path). Unset: the tag must equal `SERVICE_URL`; with both unset every AUTH is refused. A missing or empty `relay` tag is always refused. |
| `NOSTR_RELAY_INTERNAL_SECRET` | | (empty) | Shared secret (`X-Internal-Secret` header) for `/internal/v1/*`, `GET /reload`, `GET`/`POST /query/config` and `GET /info`. Unset: `/internal/v1/*` is not registered and `/reload`, `/query/config`, `/info` always return 403. |
| `NOSTR_RELAY_REDIS_ADDR` | | (empty) | Redis for cross-instance fanout (see `NOSTR_RELAY_FANOUT_MODE`) |
| `ENABLE_PPROF` | | `no` | `yes` serves Go pprof on `127.0.0.1:6060` (loopback only) |

[CONFIGURATION.md](CONFIGURATION.md) lists every setting: limits per connection and request (message size, batch size,
subscriptions, HTTP query body and filters), Redis fanout, query policy, scope rule, exposure rewrite, channel send
permission, WebSocket runtime, graceful shutdown and draining, NIP-11 fields and diagnostics.

## Trademarks

"Mosavi" and the Mosavi logo are trademarks and are not licensed under the AGPL. If you distribute a
modified version or run it as a public service, use your own name and logo so that it cannot be confused with the
official Mosavi service.

## License

Copyright (C) 2026 Mosavi

Mosavi-Relay-Service is licensed under the [GNU Affero General Public License v3.0](LICENSE).
Third-party source code included in this repository is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Use with the Mosavi backend

As part of the Mosavi backend the relay is configured through environment variables:

| Variable | Value | Purpose |
|---|---|---|
| `DRIVER` | `postgresql` | Storage backend. |
| `DATABASE_URL` | `postgres://user:password@host:5432/db?sslmode=disable&search_path=relay` | `search_path=relay` puts the event table into the `relay` schema, where Mosavi-Api-Service and Mosavi-Group-Service read it. Create the schema first (`CREATE SCHEMA relay`); the tables are created at startup. |
| `SERVICE_URL` | The WebSocket URL of this relay | Used for NIP-42 authentication. |
| `NOSTR_RELAY_REDIS_ADDR`, `NOSTR_RELAY_FANOUT_MODE=dual` | The Redis shared with Mosavi-Group-Service | Events written by other services are forwarded to connected clients. |
| `NOSTR_RELAY_INTERNAL_SECRET` | A random string | Enables `/internal/v1/*`, which Mosavi-WsGateway-Service uses in its `local` link mode (`GW_RELAY_HTTP_SECRET` must be the same value). |
| `NOSTR_RELAY_CHANNEL_SEND_PERM_MODE=enforce`, `NOSTR_RELAY_CHANNEL_SEND_PERM_URL`, `NOSTR_RELAY_CHANNEL_SEND_PERM_EXEMPT_PUBKEYS` | The base URL of Mosavi-Channel-Service; the public key of its `MosaviEventNsec` | Channel messages from muted, blacklisted or non-member authors are refused, whichever way they reach the relay (see [CONFIGURATION.md](CONFIGURATION.md#channel-send-permission)). Default off. |

All other settings are optional; see [CONFIGURATION.md](CONFIGURATION.md).

A complete walk-through for all services is in
[Running the Mosavi backend yourself](https://github.com/MosaviOrg/Mosavi-Gateway-Service/blob/main/docs/SELF_HOSTING.md).

## Network isolation

The relay does not authenticate its callers: it takes the `pubkey` request header (WebSocket upgrade and HTTP
`/query`) as sent, and Mosavi-Gateway-Service sets it after verifying the client's signature. Anyone who reaches the
relay port directly can claim any pubkey. The query policy, scope rule and anonymous-query rule only limit what a
request may ask for. The security boundary is the network: only the gateway and internal services may reach the
relay. Keep the default loopback address, or bind `-addr` to a private address that only they can reach; let clients
reach nothing but the gateway, and do not route `/internal/v1/*`, `/query/config`, `/reload` or `/info` through it.
See [CONFIGURATION.md](CONFIGURATION.md#network-isolation-the-security-boundary).
