package setup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// setupHTTPClient returns a configured *http.Client with the specified timeout.
func setupHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
	}
}

// setupHTTPGet executes a context-aware HTTP GET request with timeout bounds.
func setupHTTPGet(ctx context.Context, timeout time.Duration, targetURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	return setupHTTPClient(timeout).Do(req)
}

// setupHTTPGetWithIdleTimeout executes a context-aware HTTP GET bounded by both an overall
// totalTimeout and a per-read idleTimeout so active large downloads can finish while stalled
// transfers fail quickly.
func setupHTTPGetWithIdleTimeout(ctx context.Context, totalTimeout, idleTimeout time.Duration, targetURL string) (*http.Response, error) {
	reqCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
	}

	resp, err := client.Do(req)
	if err != nil {
		cancel()
		transport.CloseIdleConnections()
		return nil, err
	}

	resp.Body = newIdleCancelReadCloser(resp.Body, idleTimeout, func() {
		cancel()
		transport.CloseIdleConnections()
	})
	return resp, nil
}

// idleCancelReadCloser wraps an io.ReadCloser with a stall watchdog that triggers
// cancel if no bytes are read within idleTimeout.
type idleCancelReadCloser struct {
	rc          io.ReadCloser
	idleTimeout time.Duration
	cancel      context.CancelFunc
	mu          sync.Mutex
	timer       *time.Timer
	closed      bool
}

func newIdleCancelReadCloser(rc io.ReadCloser, idleTimeout time.Duration, cancel context.CancelFunc) io.ReadCloser {
	r := &idleCancelReadCloser{
		rc:          rc,
		idleTimeout: idleTimeout,
		cancel:      cancel,
	}
	if idleTimeout > 0 {
		r.timer = time.AfterFunc(idleTimeout, cancel)
	}
	return r
}

func (r *idleCancelReadCloser) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 && r.idleTimeout > 0 {
		r.mu.Lock()
		if !r.closed && r.timer != nil {
			r.timer.Reset(r.idleTimeout)
		}
		r.mu.Unlock()
	}
	return n, err
}

func (r *idleCancelReadCloser) Close() error {
	r.mu.Lock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()

	err := r.rc.Close()
	r.cancel()
	return err
}

// pathListContains returns true if the given list (e.g. PATH environment variable)
// contains the specified directory. It cleans and matches exact path segments
// to avoid false positives.
func pathListContains(list, dir string) bool {
	dirClean := filepath.Clean(dir)
	for _, p := range filepath.SplitList(list) {
		if filepath.Clean(p) == dirClean {
			return true
		}
	}
	return false
}

// verifySHA256 reads from r, calculates its SHA256 sum, and compares it
// with expectedHex. expectedHex can contain trailing fields/whitespace (e.g. from a .sha256 file).
func verifySHA256(r io.Reader, expectedHex string) error {
	fields := strings.Fields(expectedHex)
	if len(fields) == 0 {
		return fmt.Errorf("empty expected SHA256 checksum")
	}
	expected := strings.TrimSpace(fields[0])

	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))

	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("SHA256 checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}
