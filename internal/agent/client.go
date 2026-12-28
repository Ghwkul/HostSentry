package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/patchguard/patchguard/internal/models"
)

// Client performs outbound-only HTTPS and WebSocket communication with the central server.
// It never binds any inbound listening port.
type Client struct {
	baseURL    string
	httpClient *http.Client
	wsDialer   *websocket.Dialer
	token      string
}

// NewClient initializes an outbound-only agent API client.
func NewClient(serverURL string, insecure bool) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure, //nolint:gosec // explicit opt-in --insecure flag for self-signed labs
	}
	return &Client{
		baseURL: trimmed,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		},
		wsDialer: &websocket.Dialer{
			TLSClientConfig:  tlsCfg,
			HandshakeTimeout: 15 * time.Second,
		},
	}
}

// SetToken configures the Bearer token for authenticated agent RPCs.
func (c *Client) SetToken(token string) {
	c.token = token
}

// EnrollRequest is sent to POST /agent/v1/enroll.
type EnrollRequest struct {
	Token       string              `json:"token"`
	AgentID     string              `json:"agent_id"`
	Fingerprint string              `json:"fingerprint"`
	OSInfo      models.AssetContext `json:"os_info"`
}

// EnrollResponse is returned by POST /agent/v1/enroll.
type EnrollResponse struct {
	AssetID    string `json:"asset_id"`
	AgentID    string `json:"agent_id"`
	AgentToken string `json:"agent_token"`
}

// Enroll exchanges a short-lived enrollment token for a persistent agent bearer token.
func (c *Client) Enroll(ctx context.Context, enrollToken, agentID, fingerprint string, osInfo models.AssetContext) (EnrollResponse, error) {
	var resp EnrollResponse
	reqBody := EnrollRequest{
		Token:       enrollToken,
		AgentID:     agentID,
		Fingerprint: fingerprint,
		OSInfo:      osInfo,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/enroll", "", reqBody, &resp); err != nil {
		return resp, err
	}
	if resp.AgentToken == "" || resp.AssetID == "" {
		return resp, fmt.Errorf("enroll response missing asset_id or agent_token")
	}
	return resp, nil
}

// HeartbeatRequest is sent to POST /agent/v1/heartbeat.
type HeartbeatRequest struct {
	AgentID     string              `json:"agent_id"`
	AssetID     string              `json:"asset_id"`
	Fingerprint string              `json:"fingerprint"`
	OSInfo      models.AssetContext `json:"os_info"`
}

// HeartbeatResponse carries any queued commands returned by the server.
type HeartbeatResponse struct {
	OK       bool                  `json:"ok"`
	Commands []models.AgentCommand `json:"commands,omitempty"`
}

// Heartbeat reports host liveness and retrieves queued commands (fallback when WS is offline).
func (c *Client) Heartbeat(ctx context.Context, agentID, assetID, fingerprint string, osInfo models.AssetContext) ([]models.AgentCommand, error) {
	var resp HeartbeatResponse
	reqBody := HeartbeatRequest{
		AgentID:     agentID,
		AssetID:     assetID,
		Fingerprint: fingerprint,
		OSInfo:      osInfo,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/heartbeat", c.token, reqBody, &resp); err != nil {
		return nil, err
	}
	return resp.Commands, nil
}

// SendInventory uploads an InventoryReport for a collector scope.
func (c *Client) SendInventory(ctx context.Context, report models.InventoryReport) error {
	return c.doJSON(ctx, http.MethodPost, "/agent/v1/inventory", c.token, report, nil)
}

// RunControlStream maintains an outbound WebSocket stream to /agent/v1/stream for real-time
// heartbeat presence and server-pushed commands (scan_now, resync).
func (c *Client) RunControlStream(ctx context.Context, onCommand func(models.AgentCommand)) {
	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		err := c.runStreamOnce(ctx, onCommand)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("[ws] stream disconnected: %v (reconnecting in %s)", err, backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) runStreamOnce(ctx context.Context, onCommand func(models.AgentCommand)) error {
	wsURL, err := c.buildWSURL("/agent/v1/stream")
	if err != nil {
		return err
	}
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.token)

	conn, _, err := c.wsDialer.DialContext(ctx, wsURL, headers)
	if err != nil {
		return err
	}
	defer conn.Close()

	log.Printf("[ws] connected to %s", c.baseURL)

	// Keepalive ping goroutine
	pingDone := make(chan struct{})
	defer close(pingDone)
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = conn.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shutdown"),
					time.Now().Add(2*time.Second))
				return
			case <-pingDone:
				return
			case <-ticker.C:
				_ = conn.WriteControl(websocket.PingMessage, []byte("hb"), time.Now().Add(5*time.Second))
			}
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	})

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))

		var cmd models.AgentCommand
		if err := json.Unmarshal(msg, &cmd); err != nil {
			log.Printf("[ws] ignoring invalid command frame: %v", err)
			continue
		}
		if cmd.Type == "" {
			continue
		}
		log.Printf("[ws] received command id=%s type=%s", cmd.ID, cmd.Type)
		go onCommand(cmd)
	}
}

func (c *Client) buildWSURL(path string) (string, error) {
	u, err := url.Parse(c.baseURL + path)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	q := u.Query()
	if c.token != "" {
		q.Set("token", c.token)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (c *Client) doJSON(ctx context.Context, method, path, bearer string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response from %s: %w", path, err)
		}
	}
	return nil
}
