# relayer

The Nostr relay framework used by Mosavi-Relay-Service (module `github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2`,
used by the main module through a local `replace` in `go.mod`). It is a modified copy of
[fiatjaf/relayer](https://github.com/fiatjaf/relayer); this copy adds, among other things, batched event ingest, request
rewrite hooks with rejection reasons, group management, decoupled WebSocket reads and graceful shutdown. It is maintained only as
part of this repository and is not published on its own.

Logging: the server logs through `log/slog` with a stable message and key/value fields; pass the logger with
`WithLogger(*slog.Logger)` (otherwise `slog.Default()`). A printf-style `Server.Log` set by the caller still receives
INFO and above. Panics while handling a WebSocket message are recovered, logged at ERROR with the stack, and close only
that connection.

The upstream code is released under The Unlicense; see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). This
repository as a whole is licensed under the [GNU Affero General Public License v3.0](../LICENSE).
