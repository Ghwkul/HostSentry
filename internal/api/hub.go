package api

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/patchguard/patchguard/internal/models"
)

type agentConn struct {
	assetID string
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (c *agentConn) sendJSON(v any) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return c.conn.WriteJSON(v)
}

func (c *agentConn) sendPing() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.conn.WriteControl(websocket.PingMessage, []byte("pg"), time.Now().Add(5*time.Second))
}

// AgentHub maintains live outbound WebSocket control streams from enrolled agents
// so commands such as scan_now are dispatched in under 1 second.
type AgentHub struct {
	mu    sync.RWMutex
	conns map[string]*agentConn
}

// NewAgentHub creates a new AgentHub.
func NewAgentHub() *AgentHub {
	return &AgentHub{
		conns: make(map[string]*agentConn),
	}
}

// Register attaches an active WebSocket connection for an asset.
// If an older connection exists for the same asset, it is closed cleanly.
func (h *AgentHub) Register(assetID string, conn *websocket.Conn) *agentConn {
	ac := &agentConn{assetID: assetID, conn: conn}
	h.mu.Lock()
	if old, ok := h.conns[assetID]; ok {
		_ = old.conn.Close()
	}
	h.conns[assetID] = ac
	h.mu.Unlock()
	return ac
}

// Unregister removes an active WebSocket connection only if it matches the registered pointer.
func (h *AgentHub) Unregister(assetID string, ac *agentConn) {
	h.mu.Lock()
	if cur, ok := h.conns[assetID]; ok && cur == ac {
		delete(h.conns, assetID)
	}
	h.mu.Unlock()
	_ = ac.conn.Close()
}

// DisconnectAsset closes and removes any active WebSocket stream for the given asset.
func (h *AgentHub) DisconnectAsset(assetID string) {
	h.mu.Lock()
	ac, ok := h.conns[assetID]
	if ok {
		delete(h.conns, assetID)
	}
	h.mu.Unlock()
	if ok {
		_ = ac.conn.Close()
	}
}

// IsOnline reports whether the asset currently holds a live control stream.
func (h *AgentHub) IsOnline(assetID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.conns[assetID]
	return ok
}

// OnlineAssetIDs returns a snapshot map of all currently connected asset IDs.
func (h *AgentHub) OnlineAssetIDs() map[string]bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]bool, len(h.conns))
	for id := range h.conns {
		out[id] = true
	}
	return out
}

// SendCommand pushes a command immediately down an agent's active WebSocket stream.
// Returns true if delivered in real time, false if the agent is offline or send failed.
func (h *AgentHub) SendCommand(assetID string, cmd models.AgentCommand) bool {
	h.mu.RLock()
	ac, ok := h.conns[assetID]
	h.mu.RUnlock()
	if !ok {
		return false
	}

	if err := ac.sendJSON(cmd); err != nil {
		h.Unregister(assetID, ac)
		return false
	}
	return true
}

// StreamMessage represents an inbound JSON message from the agent over WebSocket.
type StreamMessage struct {
	Type    string         `json:"type"`
	Payload map[string]any `json:"payload,omitempty"`
}

func decodeStreamMessage(raw []byte) (StreamMessage, error) {
	var msg StreamMessage
	err := json.Unmarshal(raw, &msg)
	return msg, err
}
