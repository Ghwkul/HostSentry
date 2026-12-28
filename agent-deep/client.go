package main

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
)

// Client performs outbound-only HTTPS and WebSocket communication with PatchGuard.
type Client struct {
	baseURL    string
	httpClient *http.Client
	wsDialer   *websocket.Dialer
	token      string
}

func NewClient(serverURL string, insecure bool) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure, //nolint:gosec // explicit opt-in --insecure flag for labs
	}
	return &Client{
		baseURL: trimmed,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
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

func (c *Client) SetToken(token string) {
	c.token = token
}

type EnrollRequest struct {
	Token       string       `json:"token"`
	AgentID     string       `json:"agent_id"`
	Fingerprint string       `json:"fingerprint"`
	OSInfo      AssetContext `json:"os_info"`
}

type EnrollResponse struct {
	AssetID    string `json:"asset_id"`
	AgentID    string `json:"agent_id"`
	AgentToken string `json:"agent_token"`
}

func (c *Client) Enroll(ctx context.Context, enrollToken, agentID, fingerprint string, osInfo AssetContext) (EnrollResponse, error) {
	var resp EnrollResponse
	err := c.doJSON(ctx, http.MethodPost, "/agent/v1/enroll", "", EnrollRequest{
		Token:       enrollToken,
		AgentID:     agentID,
		Fingerprint: fingerprint,
		OSInfo:      osInfo,
	}, &resp)
	if err != nil {
		return resp, err
	}
	if resp.AgentToken == "" || resp.AssetID == "" {
		return resp, fmt.Errorf("enroll response missing asset_id or agent_token")
	}
	return resp, nil
}

type HeartbeatRequest struct {
	AgentID     string       `json:"agent_id"`
	AssetID     string       `json:"asset_id"`
	Fingerprint string       `json:"fingerprint"`
	OSInfo      AssetContext `json:"os_info"`
}

type HeartbeatResponse struct {
	OK       bool           `json:"ok"`
	Commands []AgentCommand `json:"commands,omitempty"`
}

func (c *Client) Heartbeat(ctx context.Context, agentID, assetID, fingerprint string, osInfo AssetContext) ([]AgentCommand, error) {
	var resp HeartbeatResponse
	err := c.doJSON(ctx, http.MethodPost, "/agent/v1/heartbeat", c.token, HeartbeatRequest{
		AgentID:     agentID,
		AssetID:     assetID,
		Fingerprint: fingerprint,
		OSInfo:      osInfo,
	}, &resp)
	if err != nil {
		return nil, err
	}
	return resp.Commands, nil
}

func (c *Client) SendInventory(ctx context.Context, report InventoryReport) error {
	return c.doJSON(ctx, http.MethodPost, "/agent/v1/inventory", c.token, report, nil)
}

func (c *Client) RunControlStream(ctx context.Context, onCommand func(AgentCommand)) {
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

func (c *Client) runStreamOnce(ctx context.Context, onCommand func(AgentCommand)) error {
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
	log.Printf("[ws] control stream connected")

	stopClose := make(chan struct{})
	defer close(stopClose)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shutdown"))
			_ = conn.Close()
		case <-stopClose:
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	})

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(5*time.Second)); err != nil {
					return
				}
			case <-stopClose:
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))

		var cmd AgentCommand
		if err := json.Unmarshal(data, &cmd); err != nil {
			continue
		}
		if cmd.Type != "" && onCommand != nil {
			go onCommand(cmd)
		}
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
	q.Set("token", c.token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (c *Client) doJSON(ctx context.Context, method, path, bearer string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return nil
}
