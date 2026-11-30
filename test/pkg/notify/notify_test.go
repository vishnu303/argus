package notify_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/notify"
)

func TestEscapeMarkdown(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"hello_world", "hello\\_world"},
		{"hello*world", "hello\\*world"},
		{"back\\slash", "back\\\\slash"},
		{"nested[bracket]test", "nested\\[bracket\\]test"},
	}

	for _, tc := range tests {
		actual := notify.EscapeMarkdown(tc.input)
		if actual != tc.expected {
			t.Errorf("escapeMarkdown(%q) = %q, expected %q", tc.input, actual, tc.expected)
		}
	}
}

func TestTitleCase(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"", ""},
		{"a", "A"},
		{"hello", "Hello"},
	}

	for _, tc := range tests {
		actual := notify.TitleCase(tc.input)
		if actual != tc.expected {
			t.Errorf("titleCase(%q) = %q, expected %q", tc.input, actual, tc.expected)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		input    time.Duration
		expected string
	}{
		{45 * time.Second, "45s"},
		{19*time.Minute + 56*time.Second, "19m 56s"},
		{2 * time.Hour, "2h"},
		{2*time.Hour + 3*time.Minute, "2h 3m"},
	}

	for _, tc := range tests {
		actual := notify.FormatDuration(tc.input)
		if actual != tc.expected {
			t.Errorf("formatDuration(%v) = %q, expected %q", tc.input, actual, tc.expected)
		}
	}
}

func TestGetOrderedStatsKeys(t *testing.T) {
	stats := map[string]int{
		"urls":            10,
		"subdomains":      5,
		"vulnerabilities": 1,
		"unknown_metric":  3,
	}

	expected := []string{"subdomains", "urls", "vulnerabilities", "unknown_metric"}
	actual := notify.GetOrderedStatsKeys(stats)

	if len(actual) != len(expected) {
		t.Fatalf("expected length %d, got %d", len(expected), len(actual))
	}
	for i := range expected {
		if actual[i] != expected[i] {
			t.Errorf("at index %d: expected %q, got %q", i, expected[i], actual[i])
		}
	}
}

func TestNotifier_SendFinding_Discord(t *testing.T) {
	var receivedPayload map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST request, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", r.Header.Get("Content-Type"))
		}

		err := json.NewDecoder(r.Body).Decode(&receivedPayload)
		if err != nil {
			t.Errorf("failed to decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := &config.NotificationConfig{
		Enabled:        true,
		MinSeverity:    "high",
		DiscordWebhook: server.URL,
	}

	notifier := notify.New(cfg)

	finding := notify.Finding{
		Target:    "example.com",
		Type:      "vulnerability",
		Name:      "Critical Vulnerability",
		Severity:  "critical",
		Timestamp: time.Now(),
	}

	err := notifier.SendFinding(finding)
	if err != nil {
		t.Fatalf("SendFinding returned error: %v", err)
	}

	if receivedPayload == nil {
		t.Fatal("no payload received by test server")
	}

	embeds, ok := receivedPayload["embeds"].([]any)
	if !ok || len(embeds) == 0 {
		t.Fatal("no embeds in Discord payload")
	}

	embed := embeds[0].(map[string]any)
	title := embed["title"].(string)
	if !strings.Contains(title, "CRITICAL") || !strings.Contains(title, "Critical Vulnerability") {
		t.Errorf("unexpected title in embed: %s", title)
	}
}

func TestShouldNotify(t *testing.T) {
	tests := []struct {
		minSeverity string
		findingSev  string
		want        bool
	}{
		{"high", "critical", true},
		{"high", "high", true},
		{"high", "medium", false},
		{"high", "low", false},
		{"high", "info", false},
		{"low", "medium", true},
		{"low", "info", false},
		{"critical", "high", false},
	}

	for _, tt := range tests {
		cfg := &config.NotificationConfig{
			Enabled:     true,
			MinSeverity: tt.minSeverity,
		}
		n := notify.New(cfg)
		if got := n.ShouldNotify(tt.findingSev); got != tt.want {
			t.Errorf("ShouldNotify(min=%s, finding=%s) = %v, want %v", tt.minSeverity, tt.findingSev, got, tt.want)
		}
	}
}

func TestPostJSONRetry(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&attempts, 1)
		if att == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	n := notify.New(&config.NotificationConfig{Enabled: true})
	n.SetClient(server.Client()) // use mock client

	err := n.PostJSON(server.URL, map[string]string{"foo": "bar"})
	if err != nil {
		t.Fatalf("expected success on retry, got: %v", err)
	}

	if atomic.LoadInt32(&attempts) != 2 {
		t.Errorf("expected 2 attempts, got %d", attempts)
	}
}

func TestPostJSONNoRetryOn400(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	n := notify.New(&config.NotificationConfig{Enabled: true})
	n.SetClient(server.Client())

	err := n.PostJSON(server.URL, map[string]string{"foo": "bar"})
	if err == nil {
		t.Fatal("expected error on 400, got nil")
	}

	if atomic.LoadInt32(&attempts) != 1 {
		t.Errorf("expected only 1 attempt for 400 Bad Request, got %d", attempts)
	}
}

func TestSendScanCompleteWebhook(t *testing.T) {
	var receivedPayload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	n := notify.New(&config.NotificationConfig{
		Enabled:    true,
		WebhookURL: server.URL,
	})
	n.SetClient(server.Client())

	scanComplete := notify.ScanComplete{
		Target:   "example.com",
		ScanID:   42,
		Duration: 5 * time.Minute,
		Stats:    map[string]int{"subdomains": 10},
	}

	err := n.SendScanComplete(scanComplete)
	if err != nil {
		t.Fatalf("SendScanComplete failed: %v", err)
	}

	if receivedPayload == nil {
		t.Fatal("expected webhook payload, got nil")
	}

	if receivedPayload["event"] != "scan_complete" {
		t.Errorf("expected event 'scan_complete', got %v", receivedPayload["event"])
	}

	scanMap, ok := receivedPayload["scan"].(map[string]any)
	if !ok {
		t.Fatalf("expected 'scan' key in payload, got: %v", receivedPayload)
	}

	if scanMap["target"] != "example.com" {
		t.Errorf("expected target 'example.com', got %v", scanMap["target"])
	}

	if int64(scanMap["scan_id"].(float64)) != 42 {
		t.Errorf("expected scan_id 42, got %v", scanMap["scan_id"])
	}
}

func TestSanitizeErrorSecrets_RedactsBotTokenAndCredentials(t *testing.T) {
	raw := `Post "https://api.telegram.org/bot123456:AAH-SecretToken/sendMessage" via https://user:secretpass@proxy.local:8080 with key sec_xyz`
	sanitized := notify.SanitizeErrorSecretsForTest(raw, "sec_xyz")

	for _, secret := range []string{"123456:AAH-SecretToken", "secretpass", "sec_xyz"} {
		if strings.Contains(sanitized, secret) {
			t.Errorf("expected secret %q to be stripped from %q", secret, sanitized)
		}
	}
	if !strings.Contains(sanitized, "/bot***/") {
		t.Errorf("expected /bot***/ in %q", sanitized)
	}
}

func TestPhase5_NotifyGuardsLimitsAndRedaction(t *testing.T) {
	// 1. Nil receiver and nil Config must not panic.
	var nilNotifier *notify.Notifier
	if nilNotifier.ShouldNotify("critical") {
		t.Error("expected nil notifier ShouldNotify to return false")
	}
	if err := nilNotifier.SendFinding(notify.Finding{Severity: "critical"}); err != nil {
		t.Errorf("nil notifier SendFinding err = %v", err)
	}
	if err := nilNotifier.SendScanComplete(notify.ScanComplete{Target: "example.com"}); err != nil {
		t.Errorf("nil notifier SendScanComplete err = %v", err)
	}
	if err := nilNotifier.SendStepComplete(notify.StepComplete{Target: "example.com"}); err != nil {
		t.Errorf("nil notifier SendStepComplete err = %v", err)
	}

	emptyCfgNotifier := notify.New(nil)
	if emptyCfgNotifier.ShouldNotify("critical") {
		t.Error("expected nil-cfg notifier ShouldNotify to return false")
	}
	if err := emptyCfgNotifier.SendScanComplete(notify.ScanComplete{Target: "example.com"}); err != nil {
		t.Errorf("nil-cfg SendScanComplete err = %v", err)
	}

	// 2. Discord omits embed["url"] for non-HTTP URLs and truncates oversized fields/aggregate <= 6000.
	var discordPayload map[string]any
	discordSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&discordPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer discordSrv.Close()

	dn := notify.New(&config.NotificationConfig{
		Enabled:        true,
		MinSeverity:    "info",
		DiscordWebhook: discordSrv.URL,
	})
	dn.SetClient(discordSrv.Client())

	err := dn.SendFinding(notify.Finding{
		Target:      "example.com",
		Type:        "takeover",
		Name:        strings.Repeat("N", 400),
		Severity:    "high",
		Description: strings.Repeat("D", 5000),
		URL:         "sub.example.com", // bare host (not http/https)
		TemplateID:  strings.Repeat("T", 1500),
	})
	if err != nil {
		t.Fatalf("SendFinding Discord failed: %v", err)
	}
	embed := discordPayload["embeds"].([]any)[0].(map[string]any)
	if _, hasURL := embed["url"]; hasURL {
		t.Errorf("expected embed.url omitted for non-HTTP finding.URL, got %v", embed["url"])
	}
	if got := len([]rune(embed["title"].(string))); got > 256 {
		t.Errorf("discord embed title exceeded 256 runes: %d", got)
	}
	if got := len([]rune(embed["description"].(string))); got > 4096 {
		t.Errorf("discord embed description exceeded 4096 runes: %d", got)
	}
	totalLen := len([]rune(embed["title"].(string))) + len([]rune(embed["description"].(string)))
	if footer, ok := embed["footer"].(map[string]any); ok {
		totalLen += len([]rune(footer["text"].(string)))
	}
	for _, rf := range embed["fields"].([]any) {
		fm := rf.(map[string]any)
		valLen := len([]rune(fm["value"].(string)))
		if valLen > 1024 {
			t.Errorf("discord field value exceeded 1024 runes: %d", valLen)
		}
		totalLen += len([]rune(fm["name"].(string))) + valLen
	}
	if totalLen > 6000 {
		t.Errorf("discord aggregate embed exceeded 6000 chars: %d", totalLen)
	}

	// 3. Telegram caps text <= 4096 runes cleanly without trailing odd '\' and escapes severity.
	var tgPayload map[string]any
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&tgPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	tgClient := tgSrv.Client()
	origTransport := tgClient.Transport
	tgClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		u := *req.URL
		u.Scheme = "http"
		u.Host = strings.TrimPrefix(tgSrv.URL, "http://")
		clone := req.Clone(req.Context())
		clone.URL = &u
		if origTransport != nil {
			return origTransport.RoundTrip(clone)
		}
		return http.DefaultTransport.RoundTrip(clone)
	})

	tn := notify.New(&config.NotificationConfig{
		Enabled:          true,
		MinSeverity:      "info",
		TelegramBotToken: "123:secret",
		TelegramChatID:   "42",
	})
	tn.SetClient(tgClient)
	if err := tn.SendFinding(notify.Finding{
		Target:      "example.com",
		Type:        "vuln",
		Name:        "Long_Name",
		Severity:    "high",
		Description: strings.Repeat("a_", 3000),
	}); err != nil {
		t.Fatalf("SendFinding Telegram failed: %v", err)
	}
	tgText, _ := tgPayload["text"].(string)
	if got := len([]rune(tgText)); got > 4096 {
		t.Errorf("telegram text exceeded 4096 runes: %d", got)
	}
	if strings.HasSuffix(strings.TrimSuffix(tgText, "\\.\\.\\."), "\\") {
		t.Errorf("telegram truncated text ended with dangling backslash")
	}

	// 4. Configured webhook secrets/URLs are redacted from PostJSON errors.
	secNotifier := notify.New(&config.NotificationConfig{
		Enabled:    true,
		WebhookURL: "https://hooks.example.com/services/SECRET_TOKEN_XYZ",
	})
	err = secNotifier.PostJSON("http://127.0.0.1:1/services/SECRET_TOKEN_XYZ", map[string]string{"k": "v"})
	if err == nil {
		t.Fatal("expected dial error on invalid local port")
	}
	if strings.Contains(err.Error(), "SECRET_TOKEN_XYZ") {
		t.Errorf("expected webhook secret redacted from PostJSON error, got %q", err.Error())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
