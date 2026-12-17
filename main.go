package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/mysql"
	"github.com/MosaviOrg/Mosavi-Eventstore/opensearch"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/MosaviOrg/Mosavi-Eventstore/sqlite3"
	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/jmoiron/sqlx"
	"github.com/kelseyhightower/envconfig"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
	"github.com/nbd-wtf/go-nostr/nip70"
	redis "github.com/redis/go-redis/v9"

	_ "net/http/pprof" // the pprof routes are served (on 127.0.0.1:6060 only) when the environment variable ENABLE_PPROF=yes is set
)

const name = "nostr-relay"

const version = "0.0.201"

// defaultListenAddr is the -addr default (loopback only).
const defaultListenAddr = "127.0.0.1:7447"

var revision = "HEAD"

var (
	_ relayer.Relay                 = (*Relay)(nil)
	_ relayer.ReqAccepter           = (*Relay)(nil)
	_ relayer.ReqAccepterWithReason = (*Relay)(nil)
	_ relayer.Informationer         = (*Relay)(nil)
	_ relayer.Logger                = (*Relay)(nil)
	_ relayer.Auther                = (*Relay)(nil)
	_ relayer.EventBroadcaster      = (*Relay)(nil)
	_ relayer.Injector              = (*Relay)(nil)
	_ relayer.EventPermissionScope  = (*Relay)(nil)

	//go:embed static
	assets embed.FS
)

// GroupManagementConfig holds the configuration for group management
type GroupManagementConfig struct {
	BotPrivateKey string
}

type Relay struct {
	driverName            string
	sqlite3Storage        *sqlite3.SQLite3Backend
	postgresStorage       *postgresql.PostgresBackend
	mysqlStorage          *mysql.MySQLBackend
	opensearchStorage     *opensearch.OpensearchStorage
	postgresReaderStorage *postgresql.PostgresBackend

	serviceURL string
	mu         sync.Mutex
	allowlist  []string
	blocklist  []string
	blockset   map[string]struct{}
	// envBlockset is NOSTR_RELAY_BLOCKED_PUBKEYS (lower-case, fixed at
	// startup); see pubkey_blocklist.go
	envBlockset map[string]struct{}

	// authRelay is the NIP-42 relay-tag policy (SERVICE_URL +
	// NOSTR_RELAY_AUTH_RELAY_HOSTS, fixed at startup); see auth_relay.go
	authRelay authRelayPolicy

	// query policy (anchor rule, search ban, kind-0 budget); see query_policy.go
	policy *queryPolicy
	// exposure rewrite (nil = off); see exposure.go
	exposure *exposure
	// channel send permission on every write path (nil = off); see
	// channel_send_perm.go
	sendPerm *channelSendPerm
	// scope cache invalidation bus (nil unless NOSTR_RELAY_SCOPE_INVAL=on
	// and Redis is configured); see scope_inval.go
	scopeInval *scopeInvalBus

	// Redis Pub/Sub (optional) for cross-instance event fanout
	redisClient  *redis.Client
	redisSub     *redis.PubSub
	redisChannel string
	instanceID   string
	// sink channel exposed to relayer.Injector
	injectCh chan nostr.Event
	// internal queue with enqueue time for TTL-based dropping
	injectQueue    chan injectedEvent
	injectTTL      time.Duration
	injectQueueCap int
	injectChCap    int

	// redis timeouts
	redisDialTimeout time.Duration
	redisRWTimeout   time.Duration
	redisOpTimeout   time.Duration

	// cross-instance fanout metrics
	fanout fanoutMetrics

	// fanout transport mode: pubsub (legacy) / dual / migrate / stream
	fanoutMode   fanoutMode
	streamName   string
	streamMaxLen int64
	// lastStreamID is the in-memory resume cursor of the stream reader; it is
	// deliberately NOT persisted across restarts (a restarting instance has no
	// live clients; new instances start at $).
	lastStreamID string

	// Group bot configuration
	botPrivateKey string

	// Group management schema (e.g., moss_api, api)
	groupSchema string

	// nip11 is the NIP-11 document built at start-up (loadNIP11); nil:
	// built per request
	nip11 *nip11.RelayInformationDocument
}

// ReaderStorage returns the read-only store if there is one, otherwise nil
func (r *Relay) ReaderStorage(ctx context.Context) eventstore.Store {
	switch r.driverName {
	case "postgresql":
		if r.postgresReaderStorage != nil {
			return r.postgresReaderStorage
		}
		return nil
	default:
		return nil
	}
}

// ReaderDB returns the read-only DB if available, otherwise fallback to main DB
func (r *Relay) ReaderDB() *sqlx.DB {
	if r.driverName == "postgresql" && r.postgresReaderStorage != nil && r.postgresReaderStorage.DB != nil {
		return r.postgresReaderStorage.DB
	}
	return r.DB()
}

func (r *Relay) Name() string {
	return "nostr-relay"
}

func (r *Relay) DB() *sqlx.DB {
	switch r.driverName {
	case "sqlite3":
		return r.sqlite3Storage.DB
	case "postgresql":
		return r.postgresStorage.DB
	case "mysql":
		return r.mysqlStorage.DB
	case "opensearch":
		return nil
	default:
		panic("unsupported backend driver")
	}
}

func (r *Relay) ServiceURL() string {
	return r.serviceURL
}

func (r *Relay) Storage(ctx context.Context) eventstore.Store {
	switch r.driverName {
	case "sqlite3":
		return r.sqlite3Storage
	case "postgresql":
		return r.postgresStorage
	case "mysql":
		return r.mysqlStorage
	case "opensearch":
		return r.opensearchStorage
	default:
		panic("unsupported backend driver")
	}
}

func (r *Relay) Init() error {
	startLogStats()
	r.initRedisPubSubFromEnv()
	r.loadBlockedPubkeysFromEnv()
	r.loadAuthRelayPolicyFromEnv()
	r.loadQueryPolicyFromEnv()
	r.loadExposureFromEnv()
	r.loadChannelSendPermFromEnv()
	r.startScopeInvalidation(scopeInvalConfigFromEnv())
	return nil
}

// ---- Cross-instance fanout via Redis Pub/Sub (optional) ----

// redisEventEnvelope is the message sent over Redis
type redisEventEnvelope struct {
	Instance string      `json:"instance"`
	Event    nostr.Event `json:"event"`
	// TsUS is the publish time (UnixMicro); receivers use it to measure
	// cross-instance fanout latency. Messages from older instances lack the
	// field (=0) and are skipped in latency stats.
	TsUS int64 `json:"ts_us,omitempty"`
}

// injectedEvent tracks when the message entered local queue to enforce TTL
type injectedEvent struct {
	evt         nostr.Event
	enqueuedAt  time.Time
	publishedUS int64 // publisher UnixMicro (envelope ts_us; 0 = unknown)
}

// initRedisPubSubFromEnv initializes Redis Pub/Sub if env vars are set.
func (r *Relay) initRedisPubSubFromEnv() {
	addr := os.Getenv("NOSTR_RELAY_REDIS_ADDR")
	if addr == "" {
		return // disabled
	}
	channel := os.Getenv("NOSTR_RELAY_REDIS_CHANNEL")
	if channel == "" {
		channel = "nostr-relay:events"
	}
	mode, err := parseFanoutMode(os.Getenv("NOSTR_RELAY_FANOUT_MODE"))
	if err != nil {
		// Misconfiguration must fail loudly: a silent fallback would strand
		// this instance on the wrong transport (same discipline as the
		// gateway's GW_CHANNEL_AGG_MODE).
		slog.Error("fanout mode misconfigured", "error", err)
		os.Exit(1)
	}
	streamName := os.Getenv("NOSTR_RELAY_STREAM_NAME")
	if streamName == "" {
		streamName = "nostr:events"
	}
	streamMaxLen := int64(20000) // replay window
	if s := os.Getenv("NOSTR_RELAY_STREAM_MAXLEN"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			streamMaxLen = n
		}
	}
	password := os.Getenv("NOSTR_RELAY_REDIS_PASSWORD")
	db := 0
	if s := os.Getenv("NOSTR_RELAY_REDIS_DB"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			db = n
		}
	}
	inst := os.Getenv("NOSTR_RELAY_INSTANCE_ID")
	if inst == "" {
		inst = randomHex(16)
	}

	// TLS + auth options for managed Redis (in-transit encryption)
	var tlsConf *tls.Config
	if v := os.Getenv("NOSTR_RELAY_REDIS_TLS"); v == "1" || v == "true" || v == "yes" {
		serverName, _, err := net.SplitHostPort(addr)
		if err != nil {
			serverName = addr
		}
		tlsConf = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
		if sv := os.Getenv("NOSTR_RELAY_REDIS_TLS_SKIP_VERIFY"); sv == "1" || sv == "true" || sv == "yes" {
			tlsConf.InsecureSkipVerify = true
			slog.Warn("redis TLS certificate verification is off (NOSTR_RELAY_REDIS_TLS_SKIP_VERIFY)")
		}
		if ca := os.Getenv("NOSTR_RELAY_REDIS_CA"); ca != "" {
			if pem, err := os.ReadFile(ca); err != nil {
				slog.Warn("redis CA file not readable; using the system roots", "name", "NOSTR_RELAY_REDIS_CA", "error", err.Error())
			} else {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(pem) {
					tlsConf.RootCAs = pool
				} else {
					slog.Warn("redis CA file has no PEM certificate; using the system roots", "name", "NOSTR_RELAY_REDIS_CA")
				}
			}
		}
	}
	username := os.Getenv("NOSTR_RELAY_REDIS_USERNAME")

	// Timeouts (configurable)
	dialTOms := 5000
	if s := os.Getenv("NOSTR_RELAY_REDIS_DIAL_TIMEOUT_MS"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			dialTOms = n
		}
	}
	rwTOms := 5000
	if s := os.Getenv("NOSTR_RELAY_REDIS_RW_TIMEOUT_MS"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			rwTOms = n
		}
	}
	opTOms := 5000
	if s := os.Getenv("NOSTR_RELAY_REDIS_OP_TIMEOUT_MS"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			opTOms = n
		}
	}

	r.redisDialTimeout = time.Duration(dialTOms) * time.Millisecond
	r.redisRWTimeout = time.Duration(rwTOms) * time.Millisecond
	r.redisOpTimeout = time.Duration(opTOms) * time.Millisecond

	r.redisClient = redis.NewClient(&redis.Options{
		Addr:         addr,
		Username:     username,
		Password:     password,
		DB:           db,
		TLSConfig:    tlsConf,
		DialTimeout:  r.redisDialTimeout,
		ReadTimeout:  r.redisRWTimeout,
		WriteTimeout: r.redisRWTimeout,
	})
	r.redisChannel = channel
	r.instanceID = inst
	r.fanoutMode = mode
	r.streamName = streamName
	r.streamMaxLen = streamMaxLen
	// TTL and buffer sizes (configurable)
	ttlSecs := 10
	if s := os.Getenv("NOSTR_RELAY_INJECT_TTL_SECS"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			ttlSecs = n
		}
	}
	r.injectTTL = time.Duration(ttlSecs) * time.Second
	r.injectQueueCap = 4096
	if s := os.Getenv("NOSTR_RELAY_INJECT_QUEUE_CAP"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			r.injectQueueCap = n
		}
	}
	r.injectChCap = 1024
	if s := os.Getenv("NOSTR_RELAY_INJECT_CH_CAP"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			r.injectChCap = n
		}
	}
	r.injectCh = make(chan nostr.Event, r.injectChCap)
	r.injectQueue = make(chan injectedEvent, r.injectQueueCap)

	// verify connectivity (non-fatal on failure)
	ctx, cancel := context.WithTimeout(context.Background(), r.redisOpTimeout)
	defer cancel()
	if err := r.redisClient.Ping(ctx).Err(); err != nil {
		if mode == fanoutPubSub || mode == fanoutDual {
			// Legacy behavior for the Pub/Sub-reading modes.
			slog.Warn("redis disabled: ping failed", "error", errText(err))
			r.redisClient = nil
			close(r.injectCh)
			r.injectCh = nil
			r.injectQueue = nil
			return
		}
		// Stream-reading modes never disable themselves: the reader loop
		// retries with capped backoff until Redis is back (unlike the Pub/Sub
		// modes, which switch fanout off for good when the first ping fails).
		slog.Warn("redis ping failed; stream reader will keep retrying", "error", errText(err))
	}

	if mode == fanoutPubSub || mode == fanoutDual {
		r.redisSub = r.redisClient.Subscribe(context.Background(), r.redisChannel)
		ch := r.redisSub.Channel()
		go func() {
			for msg := range ch {
				func() {
					defer recoverAndLog("redis pubsub receive")
					r.ingestEnvelope([]byte(msg.Payload))
				}()
			}
		}()
	} else {
		go r.runStreamReader(context.Background())
	}
	// Dispatcher: attempt to deliver before TTL; drop if waiting exceeds TTL
	go func() {
		for ie := range r.injectQueue {
			age := time.Since(ie.enqueuedAt)
			if age >= r.injectTTL {
				// expired in queue
				r.fanout.DropExpired.Add(1)
				continue
			}
			remaining := r.injectTTL - age
			select {
			case r.injectCh <- ie.evt:
				// delivered
				r.fanout.Delivered.Add(1)
				if ie.publishedUS > 0 {
					r.fanout.observeLatency(time.Now().UnixMicro() - ie.publishedUS)
				}
			case <-time.After(remaining):
				// timed out waiting downstream
				r.fanout.DropTimeout.Add(1)
			}
		}
	}()
	go r.fanout.runLogger(context.Background())
	slog.Info("redis fanout enabled", "addr", scrubText(addr), "mode", os.Getenv("NOSTR_RELAY_FANOUT_MODE"), "channel", channel, "stream", r.streamName, "stream_maxlen", r.streamMaxLen, "instance", inst, "inject_ttl", r.injectTTL.String(), "inject_queue_cap", r.injectQueueCap, "inject_ch_cap", r.injectChCap,
		"tls", tlsConf != nil, "tls_skip_verify", tlsConf != nil && tlsConf.InsecureSkipVerify, "tls_custom_ca", tlsConf != nil && tlsConf.RootCAs != nil)
}

// BroadcastEvent implements relayer.EventBroadcaster
func (r *Relay) BroadcastEvent(evt *nostr.Event) {
	if r == nil || r.redisClient == nil || evt == nil {
		return
	}
	env := redisEventEnvelope{Instance: r.instanceID, Event: *evt, TsUS: time.Now().UnixMicro()}
	payload, err := json.Marshal(env)
	if err != nil {
		slog.Error("failed to marshal event for redis", "event_id", evt.ID, "kind", evt.Kind, "error", err.Error())
		return
	}
	// pubsub/dual/migrate keep the Pub/Sub leg; stream mode drops it.
	if r.fanoutMode != fanoutStream {
		to := r.redisOpTimeout
		if to <= 0 {
			to = 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), to)
		if err := r.redisClient.Publish(ctx, r.redisChannel, payload).Err(); err != nil {
			r.fanout.PubFail.Add(1)
			logPublishFailure(&pubFailStreak, "redis publish failed", evt.ID, err)
		} else {
			r.fanout.PubOK.Add(1)
			pubFailStreak.succeed()
		}
		cancel()
	}
	// dual/migrate/stream add the stream leg.
	if r.fanoutMode != fanoutPubSub {
		r.publishStream(payload)
	}
}

// InjectEvents implements relayer.Injector to feed remote events to relayer
func (r *Relay) InjectEvents() chan nostr.Event {
	if r.injectCh != nil {
		return r.injectCh
	}
	ch := make(chan nostr.Event)
	close(ch)
	return ch
}

// randomHex returns a hex string of n random bytes.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, n*2)
	for i := 0; i < n; i++ {
		out[i*2] = hexdigits[b[i]>>4]
		out[i*2+1] = hexdigits[b[i]&0x0f]
	}
	return string(out)
}

const traceIDContextKey = "trace-id"
const rootTraceIDContextKey = "root-trace-id"

func traceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v := ctx.Value(traceIDContextKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func rootTraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v := ctx.Value(rootTraceIDContextKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

type traceIDHandler struct {
	handler slog.Handler
}

func (h traceIDHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.handler.Enabled(ctx, level)
}

func (h traceIDHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if traceID := traceIDFromContext(ctx); traceID != "" {
		r.AddAttrs(slog.String("trace_id", traceID))
	}
	if rootTraceID := rootTraceIDFromContext(ctx); rootTraceID != "" {
		r.AddAttrs(slog.String("root_trace_id", rootTraceID))
	}
	// HTTP /query requests carry the parsed client version (relayer.ClientInfo);
	// only these four fields are logged, never the raw User-Agent.
	if ci, ok := relayer.GetClientInfo(ctx); ok {
		r.AddAttrs(
			slog.String("client_app", ci.App),
			slog.String("client_ver", ci.Version),
			slog.String("client_build", ci.Build),
			slog.String("client_os", ci.OS),
		)
	}
	return h.handler.Handle(ctx, r)
}

func (h traceIDHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDHandler{handler: h.handler.WithAttrs(attrs)}
}

func (h traceIDHandler) WithGroup(name string) slog.Handler {
	return traceIDHandler{handler: h.handler.WithGroup(name)}
}

func (r *Relay) AcceptEvent(ctx context.Context, evt *nostr.Event) (bool, string) {
	if evt.CreatedAt > nostr.Now()+30*60 {
		return false, ""
	}

	if nip70.IsProtected(*evt) {
		pubkey, ok := relayer.GetAuthStatus(ctx)
		if !ok {
			return false, "auth-required: need to authenticate"
		}
		if evt.PubKey != pubkey {
			return false, "auth-required: need to authenticate"
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.blockedLocked(evt.PubKey) {
		logRefusal(ctx, "pubkey_blocklist.reject.event", "blocklist/event/"+logmask.Pubkey(evt.PubKey), "pubkey_blocklist",
			"action", "reject", "stage", "event", "pubkey_prefix", logmask.Pubkey(evt.PubKey), "kind", evt.Kind)
		return false, ""
	}
	if len(r.allowlist) > 0 {
		for _, a := range r.allowlist {
			if evt.PubKey != a {
				return false, ""
			}
		}
	}
	if len(evt.Content) > relayLimitationDocument.MaxContentLength {
		return false, ""
	}

	slog.DebugContext(ctx, "AcceptEvent", "id", evt.ID, "kind", evt.Kind, "content_len", len(evt.Content))
	return true, ""
}

// AcceptReq keeps the boolean relayer.ReqAccepter contract; the relayer
// prefers AcceptReqWithReason (query_policy.go) when both are implemented.
func (r *Relay) AcceptReq(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) bool {
	ok, _ := r.AcceptReqWithReason(ctx, id, filters, authedPubkey)
	return ok
}

// relayLimitationDocument is the NIP-11 limitation document. The message,
// subscription and subscription id limits are the enforced ones
// (applyRelayLimits sets them from the environment at start-up).
var relayLimitationDocument = &nip11.RelayLimitationDocument{
	MaxMessageLength: relayer.DefaultMaxMessageBytes,
	MaxSubscriptions: relayer.DefaultMaxSubscriptions,
	MaxFilters:       30,
	MaxLimit:         10000,
	MaxSubidLength:   relayer.DefaultMaxSubIDLength,
	MaxEventTags:     100000,
	MaxContentLength: relayer.DefaultMaxMessageBytes, // an event is never larger than its message
	MinPowDifficulty: 30,
	AuthRequired:     false,
	PaymentRequired:  false,
}

func (r *Relay) GetNIP11InformationDocument() nip11.RelayInformationDocument {
	if r.nip11 != nil {
		return *r.nip11
	}
	info, err := buildNIP11Document()
	if err != nil {
		// main checks the environment at start-up (loadNIP11); only a Relay
		// that main did not set up gets here
		slog.Error("NIP-11 environment invalid; serving the defaults", "error", err.Error())
	}
	return info
}

// loadNIP11 builds the NIP-11 document once at start-up (after the limits
// are applied): a malformed NOSTR_RELAY_<FIELD> value stops the relay at
// start-up instead of in a request.
func (r *Relay) loadNIP11() error {
	info, err := buildNIP11Document()
	if err != nil {
		return err
	}
	r.nip11 = &info
	return nil
}

// buildNIP11Document is the NIP-11 document with the NOSTR_RELAY_<FIELD>
// overrides of the environment.
func buildNIP11Document() (nip11.RelayInformationDocument, error) {
	info := nip11.RelayInformationDocument{
		Name:           "nostr-relay",
		Description:    "relay powered by the relayer framework",
		PubKey:         "",
		Contact:        "",
		SupportedNIPs:  []any{1, 2, 4, 9, 11, 12, 15, 16, 20, 22, 28, 33, 40, 42, 45, 70},
		Software:       "https://github.com/MosaviOrg/Mosavi-Relay-Service",
		Icon:           "",
		Version:        version,
		Limitation:     relayLimitationDocument,
		RelayCountries: []string{},
		LanguageTags:   []string{},
		Tags:           []string{},
		PostingPolicy:  "",
		PaymentsURL:    "",
		Fees: &nip11.RelayFeesDocument{
			Admission: []struct {
				Amount int    "json:\"amount\""
				Unit   string "json:\"unit\""
			}{},
		},
	}
	err := envconfig.Process("NOSTR_RELAY", &info)
	return info, err
}

func (r *Relay) Infof(format string, v ...any) {
	slog.Info(fmt.Sprintf(format, v...))
}

// InfofContext implements relayer.ContextLogger: same message as Infof, with
// the context handed to slog so traceIDHandler can add context fields.
func (r *Relay) InfofContext(ctx context.Context, format string, v ...any) {
	slog.InfoContext(ctx, fmt.Sprintf(format, v...))
}

func (r *Relay) Warningf(format string, v ...any) {
	slog.Warn(fmt.Sprintf(format, v...))
}

func (r *Relay) Errorf(format string, v ...any) {
	slog.Error(fmt.Sprintf(format, v...))
}

type Info struct {
	Version     string `json:"version"`
	NumEvents   int64  `json:"num_events"`
	NumSessions int64  `json:"num_sessions"`
}

func (r *Relay) ready() {
	db := r.DB()
	if db == nil {
		return
	}

	_, err := db.Exec(`
    CREATE TABLE IF NOT EXISTS blocklist (
      pubkey text NOT NULL
    );
    `)
	if err != nil {
		fatal("create table failed", "table", "blocklist", "error", errText(err))
		return
	}
	_, err = db.Exec(`
    CREATE TABLE IF NOT EXISTS allowlist (
      pubkey text NOT NULL
    );
    `)
	if err != nil {
		fatal("create table failed", "table", "allowlist", "error", errText(err))
		return
	}
	r.reload()
}

func (r *Relay) reload() {
	db := r.DB()
	if db == nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	rows, err := db.Query(`
    SELECT pubkey FROM blocklist
    `)
	if err != nil {
		slog.Error("blocklist reload failed; previous list kept", "table", "blocklist", "error", errText(err))
		return
	}
	defer rows.Close()

	r.blocklist = []string{}
	r.blockset = map[string]struct{}{}
	for rows.Next() {
		var pubkey string
		err := rows.Scan(&pubkey)
		if err != nil {
			// the list stays partially loaded (unchanged behaviour)
			slog.Error("blocklist reload failed while reading rows; list partially loaded", "table", "blocklist",
				"loaded", len(r.blocklist), "error", errText(err))
			return
		}
		r.blocklist = append(r.blocklist, pubkey)
		r.blockset[pubkey] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		slog.Error("blocklist reload failed while reading rows; list partially loaded", "table", "blocklist",
			"loaded", len(r.blocklist), "error", errText(err))
	}

	rows, err = db.Query(`
    SELECT pubkey FROM allowlist
    `)
	if err != nil {
		slog.Error("allowlist reload failed; previous list kept", "table", "allowlist", "error", errText(err))
		return
	}
	defer rows.Close()

	r.allowlist = []string{}
	for rows.Next() {
		var pubkey string
		err := rows.Scan(&pubkey)
		if err != nil {
			// the list stays partially loaded (unchanged behaviour)
			slog.Error("allowlist reload failed while reading rows; list partially loaded", "table", "allowlist",
				"loaded", len(r.allowlist), "error", errText(err))
			return
		}
		r.allowlist = append(r.allowlist, pubkey)
	}
	if err := rows.Err(); err != nil {
		slog.Error("allowlist reload failed while reading rows; list partially loaded", "table", "allowlist",
			"loaded", len(r.allowlist), "error", errText(err))
	}
}

func envDef(name, def string) string {
	value := os.Getenv(name)
	if value != "" {
		return value
	}
	return def
}

// skipEventFunc checks whether an event has expired (based on the expiration tag)
// Note: expired events are now filtered at the database query level, so this function is currently unused
// It is kept for possible future use or as a fallback
func skipEventFunc(ev *nostr.Event) bool {
	now := nostr.Now()
	for _, ex := range ev.Tags.GetAll([]string{"expiration"}) {
		v, err := strconv.ParseUint(ex.Value(), 10, 64)
		if err == nil && nostr.Timestamp(v) <= now {
			return true
		}
	}
	return false
}

// GetGroupManagementConfig returns the group management configuration
func (r *Relay) GetGroupManagementConfig() string {
	return r.botPrivateKey
}

// GetGroupManagementSchema returns the configured schema for group management tables
func (r *Relay) GetGroupManagementSchema() string {
	if r.groupSchema == "" {
		return "moss_api"
	}
	return r.groupSchema
}

// redactDSN removes the password from the connection string before it is printed.
//
// Previously databaseURL was printed as is, so the password ended up in the logs
// in plain text. Keeping the host / database name / parameters is intentional:
// "which database did it connect to" is first-hand information when troubleshooting startup problems.
//
// On a parse failure only "(unparsable)" is returned, never the original string -- falling back would make a malformed
// connection string print the password after all.
func redactDSN(dsn string) string {
	if dsn == "" {
		return ""
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "(unparsable)"
	}
	// keyword/value DSN ("host=... password=...") parses as a plain path and would be printed as is.
	if u.Scheme == "" && strings.Contains(dsn, "=") {
		return "(unparsable)"
	}
	// credentials passed as query parameters (password=, sslpassword=, ...)
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "pass") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
				q.Set(k, "xxxxx")
			}
		}
		u.RawQuery = q.Encode()
	}
	if u.User != nil {
		if _, hasPW := u.User.Password(); hasPW {
			u.User = url.UserPassword(u.User.Username(), "xxxxx")
		}
	}
	return u.Redacted()
}

// dsnSummary is what the startup log line shows of a connection string: the
// scheme and the database name of a URL, a plain path (sqlite) as is. User,
// password, host and parameters are never logged.
func dsnSummary(dsn string) string {
	redacted := redactDSN(dsn)
	if redacted == "" || redacted == "(unparsable)" {
		return redacted
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "(unparsable)"
	}
	if u.Scheme == "" {
		return redacted // a file path, e.g. the sqlite default
	}
	return u.Scheme + ":///" + strings.TrimPrefix(u.Path, "/")
}

// mountRoutes registers the relay's HTTP routes on the server's router.
// secret is NOSTR_RELAY_INTERNAL_SECRET; it guards the internal uplink API
// (/internal/v1/*, not registered without a secret) and the operator
// endpoints /query/config, /reload and /info (refused without a secret).
// /query and the WebSocket endpoint take the "pubkey" header as sent: they
// must only be reachable by the gateway and internal services.
func mountRoutes(server *relayer.Server, r *Relay, secret string) {
	sub, _ := fs.Sub(assets, "static")
	// Internal uplink API for the ws-gateway; with no secret configured the
	// routes stay unregistered (the query-service role never exposes them).
	mountInternalAPI(server.Router(), server, r.Storage, secret)
	server.Router().HandleFunc("/query", func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		store := r.Storage(ctx)
		if rs := r.ReaderStorage(ctx); rs != nil {
			store = rs
		}
		server.HandleHttpReq(w, req, store)
	})
	server.Router().HandleFunc("/query/config", queryConfigHandler(secret, server.HandleHTTPQueryConfig))
	server.Router().HandleFunc("/info", infoHandler(secret, r))
	server.Router().HandleFunc("/reload", reloadHandler(secret, r.reload))
	server.Router().Handle("/", http.FileServer(http.FS(sub)))
}

// infoHandler serves GET /info (version, stored event count, open DB
// connections). It runs a full count(*) over the event table, so it is an
// operator endpoint guarded by the internal secret like /query/config.
func infoHandler(secret string, r *Relay) http.HandlerFunc {
	return requireInternalSecret(secret, func(w http.ResponseWriter, req *http.Request) {
		w.Header().Add("content-type", "application/json")
		info := Info{
			Version: version,
		}
		if db := r.DB(); db != nil {
			if err := db.QueryRowContext(req.Context(), "select count(*) from event").Scan(&info.NumEvents); err != nil {
				slog.Log(req.Context(), ctxErrLevel(err, slog.LevelError), "info: count events failed", "error", errText(err))
			}
			info.NumSessions = int64(db.Stats().OpenConnections)
		}
		json.NewEncoder(w).Encode(info)
	})
}

// cliConfig is the command line, with the environment filling what the
// command line leaves out.
type cliConfig struct {
	addr          string
	driver        string
	databaseURL   string
	roDatabaseURL string
	serviceURL    string
	botPrivateKey string
	groupSchema   string
	version       bool
}

// parseCLI parses args with fs. The precedence is flag, then environment,
// then built-in default. Secrets (DATABASE_URL, RO_DATABASE_URL,
// BOT_PRIVATE_KEY) are never flag defaults: the usage text printed for -h or
// a bad flag shows every default, so they are read from the environment only
// after parsing, when the flag was not given.
func parseCLI(fs *flag.FlagSet, args []string, getenv func(string) string) (cliConfig, error) {
	envOr := func(name, def string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return def
	}
	var c cliConfig
	// Loopback by default: the relay trusts the "pubkey" header as sent, so
	// only the gateway and internal services may reach it. Override with
	// -addr (e.g. a private-network address) when they run on other hosts.
	fs.StringVar(&c.addr, "addr", defaultListenAddr, "listen address (keep it reachable only by the gateway and internal services)")
	fs.StringVar(&c.driver, "driver", envOr("DRIVER", "postgresql"), "driver name (sqlite3/postgresql/mysql/opensearch)")
	fs.StringVar(&c.databaseURL, "database", "", "connection string (default: $DATABASE_URL, else nostr-relay.sqlite)")
	fs.StringVar(&c.roDatabaseURL, "ro-database", "", "read-only database connection string (default: $RO_DATABASE_URL)")
	fs.StringVar(&c.serviceURL, "service-url", envOr("SERVICE_URL", ""), "service URL")
	fs.StringVar(&c.botPrivateKey, "bot-private-key", "", "bot private key for group management (default: $BOT_PRIVATE_KEY)")
	// group management schema flag (defaults: GROUP_MGMT_SCHEMA or RELAY_GROUP_SCHEMA or moss_api)
	fs.StringVar(&c.groupSchema, "group-mgmt-schema", envOr("GROUP_MGMT_SCHEMA", envOr("RELAY_GROUP_SCHEMA", "moss_api")),
		"schema name for group management tables (e.g., moss_api, api)")
	fs.BoolVar(&c.version, "version", false, "show version")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if !given["database"] {
		c.databaseURL = envOr("DATABASE_URL", "nostr-relay.sqlite")
	}
	if !given["ro-database"] {
		c.roDatabaseURL = getenv("RO_DATABASE_URL")
	}
	if !given["bot-private-key"] {
		c.botPrivateKey = getenv("BOT_PRIVATE_KEY")
	}
	return c, nil
}

func main() {
	applyLogLevel(os.Getenv("LOG_LEVEL"))

	cli, _ := parseCLI(flag.CommandLine, os.Args[1:], os.Getenv) // ExitOnError: a bad flag exits in Parse
	if cli.version {
		fmt.Println(version)
		os.Exit(0)
	}

	var r Relay
	r.driverName = cli.driver
	r.serviceURL = cli.serviceURL
	r.botPrivateKey = cli.botPrivateKey
	r.groupSchema = cli.groupSchema
	addr, databaseURL, roDatabaseURL := cli.addr, cli.databaseURL, cli.roDatabaseURL

	if r.botPrivateKey != "" {
		k, err := normalizeBotPrivateKey(r.botPrivateKey)
		if err != nil {
			fatal("invalid bot private key", "error", err.Error()) // fixed text, no key material
		}
		r.botPrivateKey = k
	}

	host, sport, err := net.SplitHostPort(addr)
	if err != nil {
		fatal("failed to parse listen address", "error", err.Error())
	}
	port, err := net.LookupPort("tcp", sport)
	if err != nil {
		fatal("failed to parse listen port", "error", err.Error())
	}

	if envDef("ENABLE_PPROF", "no") == "yes" {
		// Loopback only: the profiling endpoints expose memory contents and
		// must never be reachable from the network.
		go func() {
			err := http.ListenAndServe("127.0.0.1:6060", nil)
			slog.Warn("pprof server stopped", "error", errText(err))
		}()
	}

	slog.Info("database configured", "driver", r.driverName, "database", dsnSummary(databaseURL),
		"ro_database", dsnSummary(roDatabaseURL), "log_level", logLevel.Level().String())
	switch r.driverName {
	case "sqlite3", "":
		r.sqlite3Storage = &sqlite3.SQLite3Backend{
			DatabaseURL:    databaseURL,
			QueryLimit:     relayLimitationDocument.MaxLimit,
			QueryTagsLimit: relayLimitationDocument.MaxEventTags,
		}
	case "postgresql":
		r.postgresStorage = &postgresql.PostgresBackend{
			DatabaseURL:           databaseURL,
			QueryLimit:            relayLimitationDocument.MaxLimit,
			QueryTagsLimit:        relayLimitationDocument.MaxEventTags,
			KeepRecentEvents:      true,
			EnableQueryComparison: os.Getenv("ENABLE_QUERY_COMPARISON") == "true",
			UseOldQuery:           os.Getenv("USE_OLD_QUERY") == "true",
		}
		if roDatabaseURL != "" {
			r.postgresReaderStorage = &postgresql.PostgresBackend{
				DatabaseURL:           roDatabaseURL,
				QueryLimit:            relayLimitationDocument.MaxLimit,
				QueryTagsLimit:        relayLimitationDocument.MaxEventTags,
				KeepRecentEvents:      true,
				EnableQueryComparison: os.Getenv("ENABLE_QUERY_COMPARISON") == "true",
				UseOldQuery:           os.Getenv("USE_OLD_QUERY") == "true",
			}
			// Read-only database initialization: no DDL is executed, only the default limits are assigned
			if err := r.postgresReaderStorage.InitReadOnly(); err != nil {
				fatal("failed to init read-only Postgres DB", "error", errText(err))
			}
		}
	case "mysql":
		r.mysqlStorage = &mysql.MySQLBackend{
			DatabaseURL:    databaseURL,
			QueryLimit:     relayLimitationDocument.MaxLimit,
			QueryTagsLimit: relayLimitationDocument.MaxEventTags,
		}
	case "opensearch":
		r.opensearchStorage = &opensearch.OpensearchStorage{
			URL:       databaseURL,
			IndexName: "",
			Insecure:  true,
		}
	default:
		slog.Error("unsupported backend driver", "driver", r.driverName)
		os.Exit(2)
	}

	limits := loadRelayLimits()
	applyRelayLimits(limits)
	if err := r.loadNIP11(); err != nil {
		fatal("invalid NIP-11 environment (NOSTR_RELAY_<FIELD>)", "error", err.Error())
	}
	wsRuntime := loadWSRuntimeConfig()
	wsRuntime.logStartup()
	server, err := relayer.NewServer(
		&r,
		append([]relayer.Option{
			relayer.WithLogger(slog.Default()),
			relayer.WithPerConnectionLimiter(5.0, 1),
			relayer.WithLimits(limits),
			// skipEventFunc is commented out because expired events are now filtered at the database query level
			// relayer.WithSkipEventFunc(skipEventFunc),
		}, wsRuntime.serverOptions()...)...,
	)
	if err != nil {
		fatal("failed to create server", "error", errText(err))
	}
	r.ready()

	if db := r.DB(); db != nil {
		r.DB().SetConnMaxLifetime(1 * time.Minute)
		r.DB().SetMaxOpenConns(80)
		r.DB().SetMaxIdleConns(10)
		r.DB().SetConnMaxIdleTime(30 * time.Second)
	}

	server.SetHTTPQueryLimits(relayer.HTTPQueryLimits{MaxFilters: loadHTTPMaxFilters()})
	mountRoutes(server, &r, os.Getenv("NOSTR_RELAY_INTERNAL_SECRET"))

	if err := serve(server, host, port, wsRuntime, nil); err != nil {
		fatal("server terminated", "error", errText(err))
	}
}
