package relayer

import (
	"sync"
	"sync/atomic"

	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
	"golang.org/x/time/rate"
)

type WebSocket struct {
	conn  *websocket.Conn
	mutex sync.Mutex

	// nip42
	challenge string
	authed    string
	limiter   *rate.Limiter
}

func (ws *WebSocket) WriteJSON(any interface{}) error {
	// Monitor EventEnvelope serialization (the active count is decreased only on success)
	isEventEnvelope := false
	if _, ok := any.(nostr.EventEnvelope); ok {
		isEventEnvelope = true
	}

	ws.mutex.Lock()
	defer ws.mutex.Unlock()
	err := ws.conn.WriteJSON(any)

	// Decrease the active count only when the EventEnvelope was sent successfully
	if err == nil && isEventEnvelope {
		atomic.AddInt64(&activeEventEnvelopes, -1)
	}

	return err
}

func (ws *WebSocket) WriteMessage(t int, b []byte) error {
	ws.mutex.Lock()
	defer ws.mutex.Unlock()
	return ws.conn.WriteMessage(t, b)
}
