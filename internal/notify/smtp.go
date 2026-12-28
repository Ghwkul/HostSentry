package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// SMTPConfig defines outbound email delivery configuration (admin-managed).
type SMTPConfig struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLSMode     string `json:"tls_mode"` // starttls | tls | none
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	FromAddress string `json:"from_address"`
	FromName    string `json:"from_name"`
}

// SanitizeHeader removes CR, LF, and NUL bytes to prevent SMTP header injection.
func SanitizeHeader(s string) string {
	r := strings.NewReplacer("\r", "", "\n", "", "\x00", "")
	return strings.TrimSpace(r.Replace(s))
}

// SendEmail sends a MIME multipart/alternative email using the configured TLS mode.
func SendEmail(cfg SMTPConfig, to []string, subject, htmlBody, textBody string) error {
	host := SanitizeHeader(cfg.Host)
	if host == "" {
		return fmt.Errorf("smtp host is required")
	}
	port := cfg.Port
	if port <= 0 {
		port = 587
	}
	fromRaw := SanitizeHeader(cfg.FromAddress)
	fromAddr, err := mail.ParseAddress(fromRaw)
	if err != nil {
		return fmt.Errorf("invalid from_address %q: %w", fromRaw, err)
	}

	var recipients []string
	for _, raw := range to {
		clean := SanitizeHeader(raw)
		if clean == "" {
			continue
		}
		parsed, err := mail.ParseAddress(clean)
		if err != nil {
			return fmt.Errorf("invalid recipient %q: %w", clean, err)
		}
		recipients = append(recipients, parsed.Address)
	}
	if len(recipients) == 0 {
		return fmt.Errorf("at least one valid recipient is required")
	}

	fromHeader := fromAddr.Address
	if name := SanitizeHeader(cfg.FromName); name != "" {
		fromHeader = (&mail.Address{Name: name, Address: fromAddr.Address}).String()
	}

	msg := buildMIMEMessage(fromHeader, recipients, SanitizeHeader(subject), htmlBody, textBody, host)

	addr := fmt.Sprintf("%s:%d", host, port)
	tlsMode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if tlsMode == "" {
		if port == 465 {
			tlsMode = "tls"
		} else {
			tlsMode = "starttls"
		}
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	var conn net.Conn
	if tlsMode == "tls" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect smtp %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp handshake: %w", err)
	}
	defer client.Close()

	if tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp server %s does not advertise STARTTLS", addr)
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}

	if user := SanitizeHeader(cfg.Username); user != "" {
		auth := smtp.PlainAuth("", user, cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}

	if err := client.Mail(fromAddr.Address); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp RCPT TO %s: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return client.Quit()
}

func buildMIMEMessage(fromHeader string, to []string, subject, htmlBody, textBody, host string) []byte {
	boundary := randomBoundary()
	msgID := fmt.Sprintf("<%s@%s>", boundary, SanitizeHeader(host))
	if textBody == "" && htmlBody != "" {
		textBody = "View this alert in an HTML-capable email client."
	}

	var b strings.Builder
	b.WriteString("From: " + fromHeader + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: " + msgID + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	b.WriteString(textBody + "\r\n\r\n")

	if htmlBody != "" {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Type: text/html; charset=UTF-8\r\n\r\n")
		b.WriteString(htmlBody + "\r\n\r\n")
	}

	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String())
}

func randomBoundary() string {
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

// DetectWebhookFormat infers the target chat/alerting platform from a webhook URL.
func DetectWebhookFormat(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "generic"
	}
	host := strings.ToLower(u.Hostname())
	path := strings.ToLower(u.Path)
	full := host + path

	switch {
	case strings.Contains(host, "hooks.slack.com") || strings.Contains(host, "slack.com"):
		return "slack"
	case (strings.Contains(host, "discord.com") || strings.Contains(host, "discordapp.com")) && strings.Contains(path, "/api/webhooks"):
		return "discord"
	case strings.Contains(host, "webhook.office.com") || strings.Contains(host, "outlook.office") || strings.Contains(host, "logic.azure.com") || strings.Contains(host, "powerplatform.com"):
		return "teams"
	case strings.Contains(host, "mattermost") || (strings.Contains(full, "mattermost") && strings.Contains(path, "/hooks/")):
		return "mattermost"
	case host == "ntfy.sh" || strings.HasPrefix(host, "ntfy.") || strings.Contains(host, ".ntfy."):
		return "ntfy"
	default:
		return "generic"
	}
}

// SendWebhook dispatches an alert payload formatted for the target provider.
func SendWebhook(ctx context.Context, rawURL, format, title, message, severity string) error {
	trimmed := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid webhook URL")
	}

	fmtName := strings.ToLower(strings.TrimSpace(format))
	if fmtName == "" || fmtName == "auto" {
		fmtName = DetectWebhookFormat(trimmed)
	}

	sev := strings.ToUpper(strings.TrimSpace(severity))
	if sev == "" {
		sev = "INFO"
	}

	var bodyBytes []byte
	contentType := "application/json"
	ntfyPriority := "3"
	color := "#3B82F6"
	discordColor := 3899126
	switch strings.ToLower(sev) {
	case "critical":
		color = "#DC2626"
		discordColor = 14427686
		ntfyPriority = "5"
	case "high":
		color = "#EA580C"
		discordColor = 15357964
		ntfyPriority = "4"
	case "medium":
		color = "#D97706"
		discordColor = 14251782
		ntfyPriority = "3"
	}

	switch fmtName {
	case "slack":
		bodyBytes, err = json.Marshal(map[string]any{
			"text": fmt.Sprintf("*[%s] %s*", sev, title),
			"attachments": []map[string]any{
				{"color": color, "text": message},
			},
		})
	case "discord":
		bodyBytes, err = json.Marshal(map[string]any{
			"embeds": []map[string]any{
				{
					"title":       fmt.Sprintf("[%s] %s", sev, title),
					"description": message,
					"color":       discordColor,
				},
			},
		})
	case "teams":
		bodyBytes, err = json.Marshal(map[string]any{
			"@type":      "MessageCard",
			"@context":   "http://schema.org/extensions",
			"themeColor": strings.TrimPrefix(color, "#"),
			"summary":    title,
			"title":      fmt.Sprintf("[%s] %s", sev, title),
			"text":       message,
		})
	case "mattermost":
		bodyBytes, err = json.Marshal(map[string]any{
			"text": fmt.Sprintf("#### [%s] %s\n%s", sev, title, message),
		})
	case "ntfy":
		contentType = "text/plain"
		bodyBytes = []byte(message)
	default:
		bodyBytes, err = json.Marshal(map[string]any{
			"title":     title,
			"message":   message,
			"severity":  strings.ToLower(sev),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	}
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, trimmed, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "PatchGuard-Notifier/1.0")
	if fmtName == "ntfy" {
		req.Header.Set("Title", SanitizeHeader(fmt.Sprintf("[%s] %s", sev, title)))
		req.Header.Set("Priority", ntfyPriority)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook POST failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}
