package notify

import (
	"errors"
	"net/http"
)

func (n *Notifier) SetClient(client *http.Client) {
	n.client = client
}

func (n *Notifier) PostJSON(url string, payload any) error {
	return n.postJSON(url, payload)
}

// SanitizeErrorSecretsForTest exposes secret redaction for error strings in tests.
func SanitizeErrorSecretsForTest(msg string, secrets ...string) string {
	err := sanitizeErrorSecrets(errors.New(msg), secrets...)
	if err == nil {
		return ""
	}
	return err.Error()
}
