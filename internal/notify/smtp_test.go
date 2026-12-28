package notify

import "testing"

func TestSanitizeHeader(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"Normal Subject", "Normal Subject"},
		{"Alert\r\nBcc: evil@attacker.com", "AlertBcc: evil@attacker.com"},
		{"Line1\nLine2\rLine3\x00!", "Line1Line2Line3!"},
		{"  trimmed  ", "trimmed"},
	}

	for _, tc := range tests {
		got := SanitizeHeader(tc.in)
		if got != tc.want {
			t.Fatalf("SanitizeHeader(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDetectWebhookFormat(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://hooks.slack.com/services/T000/B000/XXXX", "slack"},
		{"https://discord.com/api/webhooks/123456/abcdef", "discord"},
		{"https://discordapp.com/api/webhooks/123456/abcdef", "discord"},
		{"https://contoso.webhook.office.com/webhookb2/abc/IncomingWebhook/def", "teams"},
		{"https://prod-01.westus.logic.azure.com/workflows/xyz/triggers/manual/paths/invoke", "teams"},
		{"https://mattermost.company.local/hooks/abcdef123456", "mattermost"},
		{"https://ntfy.sh/patchguard-alerts", "ntfy"},
		{"https://ntfy.internal.example/ops", "ntfy"},
		{"https://siem.example.com/ingest/patchguard", "generic"},
		{"not-a-url", "generic"},
	}

	for _, tc := range tests {
		got := DetectWebhookFormat(tc.url)
		if got != tc.want {
			t.Fatalf("DetectWebhookFormat(%q) = %q, want %q", tc.url, got, tc.want)
		}
	}
}
