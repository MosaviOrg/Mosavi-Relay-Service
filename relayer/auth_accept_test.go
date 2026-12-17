package relayer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// authRelay is a testRelay that supports NIP-42 and refuses one pubkey.
type authRelay struct {
	testRelay
	url     string
	blocked string
}

func (r *authRelay) ServiceURL() string { return r.url }

type authOnlyRelay struct {
	testRelay
	url string
}

func (r *authOnlyRelay) ServiceURL() string { return r.url }

func (r *authRelay) AcceptAuth(ctx context.Context, pubkey string) (bool, string) {
	if pubkey == r.blocked {
		return false, "blocked: not allowed"
	}
	return true, ""
}

const authTestURL = "wss://relay.example.com"
const authTestChallenge = "chal-1"

func authEvent(t *testing.T, sk string) nostr.Event {
	t.Helper()
	ev := nostr.Event{
		Kind:      nostr.KindClientAuthentication,
		CreatedAt: nostr.Now(),
		Tags:      nostr.Tags{{"relay", authTestURL}, {"challenge", authTestChallenge}},
	}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return ev
}

// runAuth sends one AUTH through doAuth over a real websocket and returns the
// OK envelope the client received and the resulting ws.authed.
func runAuth(t *testing.T, s *Server, ev nostr.Event) (nostr.OKEnvelope, string) {
	t.Helper()
	authed := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		ws := &WebSocket{conn: c, challenge: authTestChallenge}
		_, msg, err := c.ReadMessage()
		if err != nil {
			t.Error(err)
			return
		}
		var req []json.RawMessage
		if err := json.Unmarshal(msg, &req); err != nil {
			t.Error(err)
			return
		}
		s.doAuth(context.Background(), ws, req, nil)
		authed <- ws.authed
		// keep the conn open until the client has read the reply
		_, _, _ = c.ReadMessage()
	}))
	defer srv.Close()

	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, _ := json.Marshal([]any{"AUTH", ev})
	if err := c.WriteMessage(websocket.TextMessage, b); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, reply, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(reply, &arr); err != nil || len(arr) != 4 {
		t.Fatalf("decode OK %s: %v", reply, err)
	}
	var env nostr.OKEnvelope
	_ = json.Unmarshal(arr[1], &env.EventID)
	_ = json.Unmarshal(arr[2], &env.OK)
	_ = json.Unmarshal(arr[3], &env.Reason)
	select {
	case a := <-authed:
		return env, a
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish doAuth")
	}
	return env, ""
}

func TestDoAuthAcceptAuthRefusesBlocked(t *testing.T) {
	blockedSK := nostr.GeneratePrivateKey()
	blockedPK, _ := nostr.GetPublicKey(blockedSK)
	r := &authRelay{url: authTestURL, blocked: blockedPK}
	s, err := NewServer(r)
	if err != nil {
		t.Fatal(err)
	}

	env, authed := runAuth(t, s, authEvent(t, blockedSK))
	if env.OK || env.Reason != "blocked: not allowed" {
		t.Fatalf("blocked AUTH: ok=%v reason=%q", env.OK, env.Reason)
	}
	if authed != "" {
		t.Fatalf("blocked pubkey became ws.authed: %q", authed)
	}

	okSK := nostr.GeneratePrivateKey()
	okPK, _ := nostr.GetPublicKey(okSK)
	env, authed = runAuth(t, s, authEvent(t, okSK))
	if !env.OK || authed != okPK {
		t.Fatalf("normal AUTH: ok=%v reason=%q authed=%q", env.OK, env.Reason, authed)
	}
}

// A relay without AuthAccepter keeps the previous behaviour.
func TestDoAuthWithoutAuthAccepter(t *testing.T) {
	s, err := NewServer(&authOnlyRelay{url: authTestURL})
	if err != nil {
		t.Fatal(err)
	}
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	env, authed := runAuth(t, s, authEvent(t, sk))
	if !env.OK || authed != pk {
		t.Fatalf("AUTH without accepter: ok=%v reason=%q authed=%q", env.OK, env.Reason, authed)
	}
}
