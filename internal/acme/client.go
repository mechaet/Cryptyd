package acme

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"certpilot/internal/version"
)

type Client struct {
	DirectoryURL string
	HTTP         *http.Client
	AccountKey   crypto.Signer
	KID          string
	UserAgent    string

	mu        sync.Mutex
	directory *Directory
	nonces    []string
}

func NewClient(directoryURL string, accountKey crypto.Signer) *Client {
	return &Client{
		DirectoryURL: directoryURL,
		HTTP:         &http.Client{Timeout: 60 * time.Second},
		AccountKey:   accountKey,
		UserAgent:    version.UserAgent(runtime.GOOS, runtime.GOARCH),
	}
}

func (c *Client) Directory(ctx context.Context) (*Directory, error) {
	c.mu.Lock()
	if c.directory != nil {
		dir := c.directory
		c.mu.Unlock()
		return dir, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.DirectoryURL, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	c.captureNonce(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory discovery failed: HTTP %d", resp.StatusCode)
	}
	var dir Directory
	if err := json.NewDecoder(resp.Body).Decode(&dir); err != nil {
		return nil, err
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" || dir.RevokeCert == "" {
		return nil, fmt.Errorf("directory is missing required ACME endpoints")
	}
	c.mu.Lock()
	c.directory = &dir
	c.mu.Unlock()
	return &dir, nil
}

func (c *Client) EnsureAccount(ctx context.Context, email string, tosAgreed bool) (*Account, error) {
	if !tosAgreed {
		return nil, fmt.Errorf("terms of service must be accepted before creating an ACME account")
	}
	dir, err := c.Directory(ctx)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"termsOfServiceAgreed": true,
		"onlyReturnExisting":   true,
	}
	acc, loc, err := c.postAccount(ctx, dir.NewAccount, payload)
	if err == nil {
		if loc != "" {
			c.KID = loc
		}
		return acc, nil
	}
	if !isAccountDoesNotExist(err) {
		return nil, err
	}
	payload = map[string]any{
		"termsOfServiceAgreed": true,
	}
	if email != "" {
		contact := email
		if !strings.HasPrefix(contact, "mailto:") {
			contact = "mailto:" + contact
		}
		payload["contact"] = []string{contact}
	}
	acc, loc, err = c.postAccount(ctx, dir.NewAccount, payload)
	if err != nil {
		return nil, err
	}
	if loc != "" {
		c.KID = loc
	}
	return acc, nil
}

func (c *Client) postAccount(ctx context.Context, url string, payload any) (*Account, string, error) {
	var acc Account
	resp, body, err := c.signedPOST(ctx, url, payload, true)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, "", parseProblem(resp, body)
	}
	if err := json.Unmarshal(body, &acc); err != nil {
		return nil, "", err
	}
	return &acc, resp.Header.Get("Location"), nil
}

func (c *Client) NewOrder(ctx context.Context, req NewOrderRequest) (*Order, error) {
	dir, err := c.Directory(ctx)
	if err != nil {
		return nil, err
	}
	if req.Profile != "" && req.Profile != "auto" && req.Profile != "default" {
		if len(dir.Meta.Profiles) > 0 {
			if _, ok := dir.Meta.Profiles[req.Profile]; !ok {
				return nil, fmt.Errorf("profile %q is not advertised by the ACME directory", req.Profile)
			}
		}
	} else {
		req.Profile = ""
	}
	if req.Replaces != "" && dir.RenewalInfo == "" {
		req.Replaces = ""
	}
	resp, body, err := c.signedPOST(ctx, dir.NewOrder, req, false)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, parseProblem(resp, body)
	}
	var order Order
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, err
	}
	order.URL = resp.Header.Get("Location")
	return &order, nil
}

func (c *Client) GetOrder(ctx context.Context, orderURL string) (*Order, error) {
	var order Order
	resp, err := c.postAsGet(ctx, orderURL, &order)
	if err != nil {
		return nil, err
	}
	order.URL = orderURL
	if ra := retryAfter(resp); ra > 0 {
		_ = ra
	}
	return &order, nil
}

func (c *Client) GetAuthorization(ctx context.Context, authzURL string) (*Authorization, error) {
	var authz Authorization
	if _, err := c.postAsGet(ctx, authzURL, &authz); err != nil {
		return nil, err
	}
	authz.URL = authzURL
	return &authz, nil
}

func (c *Client) AcceptChallenge(ctx context.Context, challengeURL string) (*Challenge, *http.Response, error) {
	resp, body, err := c.signedPOST(ctx, challengeURL, map[string]any{}, false)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp, parseProblem(resp, body)
	}
	var ch Challenge
	if err := json.Unmarshal(body, &ch); err != nil {
		return nil, resp, err
	}
	return &ch, resp, nil
}

func (c *Client) Finalize(ctx context.Context, finalizeURL string, csrDER []byte) (*Order, error) {
	payload := map[string]string{"csr": b64(csrDER)}
	resp, body, err := c.signedPOST(ctx, finalizeURL, payload, false)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseProblem(resp, body)
	}
	var order Order
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, err
	}
	return &order, nil
}

func (c *Client) FetchCertificate(ctx context.Context, certURL string) ([]byte, string, error) {
	resp, body, err := c.signedPOSTRaw(ctx, certURL, nil, false)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", parseProblem(resp, body)
	}
	return body, resp.Header.Get("Link"), nil
}

func (c *Client) WaitOrder(ctx context.Context, orderURL string, want ...string) (*Order, error) {
	wanted := map[string]bool{}
	for _, s := range want {
		wanted[s] = true
	}
	deadline := time.Now().Add(3 * time.Minute)
	delay := time.Second
	for {
		order, err := c.GetOrder(ctx, orderURL)
		if err != nil {
			return nil, err
		}
		if wanted[order.Status] || order.Status == "invalid" {
			return order, nil
		}
		if time.Now().After(deadline) {
			return order, fmt.Errorf("timed out waiting for order status %v (last=%s)", want, order.Status)
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, err
		}
		if delay < 5*time.Second {
			delay *= 2
		}
	}
}

func (c *Client) WaitAuthorization(ctx context.Context, authzURL string) (*Authorization, error) {
	deadline := time.Now().Add(3 * time.Minute)
	delay := time.Second
	for {
		authz, err := c.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, err
		}
		if authz.Status == "valid" || authz.Status == "invalid" {
			return authz, nil
		}
		if time.Now().After(deadline) {
			return authz, fmt.Errorf("timed out waiting for authorization (last=%s)", authz.Status)
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, err
		}
		if delay < 5*time.Second {
			delay *= 2
		}
	}
}

func (c *Client) GetRenewalInfo(ctx context.Context, certID string) (*RenewalInfo, error) {
	dir, err := c.Directory(ctx)
	if err != nil {
		return nil, err
	}
	if dir.RenewalInfo == "" {
		return nil, fmt.Errorf("directory does not advertise renewalInfo")
	}
	url := strings.TrimRight(dir.RenewalInfo, "/") + "/" + certID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, parseProblem(resp, body)
	}
	var info RenewalInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, err
	}
	if !info.SuggestedWindow.Valid() {
		return nil, fmt.Errorf("invalid ARI suggestedWindow")
	}
	info.RetryAfter = clampARIRetry(retryAfter(resp))
	return &info, nil
}

func (c *Client) Revoke(ctx context.Context, certDER []byte, reason int, useCertKey crypto.Signer) error {
	dir, err := c.Directory(ctx)
	if err != nil {
		return err
	}
	payload := RevokeRequest{Certificate: b64(certDER)}
	if reason >= 0 {
		payload.Reason = &reason
	}
	if useCertKey != nil {
		origKey, origKID := c.AccountKey, c.KID
		c.AccountKey = useCertKey
		c.KID = ""
		defer func() {
			c.AccountKey = origKey
			c.KID = origKID
		}()
		resp, body, err := c.signedPOST(ctx, dir.RevokeCert, payload, true)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return parseProblem(resp, body)
		}
		return nil
	}
	resp, body, err := c.signedPOST(ctx, dir.RevokeCert, payload, false)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return parseProblem(resp, body)
	}
	return nil
}

func (c *Client) postAsGet(ctx context.Context, url string, dest any) (*http.Response, error) {
	resp, body, err := c.signedPOSTRaw(ctx, url, nil, false)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp, parseProblem(resp, body)
	}
	if dest != nil {
		if err := json.Unmarshal(body, dest); err != nil {
			return resp, err
		}
	}
	return resp, nil
}

func (c *Client) signedPOST(ctx context.Context, url string, payload any, useJWK bool) (*http.Response, []byte, error) {
	var raw []byte
	var err error
	if payload != nil {
		raw, err = json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
	}
	return c.signedPOSTRaw(ctx, url, raw, useJWK)
}

func (c *Client) signedPOSTRaw(ctx context.Context, url string, payload []byte, useJWK bool) (*http.Response, []byte, error) {
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		nonce, err := c.nonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		header := jwsHeader{Nonce: nonce, URL: url}
		if useJWK || c.KID == "" {
			jwk, err := accountJWKHeader(c.AccountKey)
			if err != nil {
				return nil, nil, err
			}
			header.JWK = jwk
		} else {
			header.KID = c.KID
		}
		body, err := signJWS(c.AccountKey, header, payload)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		c.setHeaders(req)
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, nil, err
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		c.captureNonce(resp)
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			wait := retryAfter(resp)
			if wait <= 0 {
				wait = time.Duration(1<<attempt) * time.Second
			}
			if err := sleepCtx(ctx, wait); err != nil {
				return resp, respBody, err
			}
			lastErr = parseProblem(resp, respBody)
			continue
		}
		if isBadNonce(resp, respBody) {
			lastErr = parseProblem(resp, respBody)
			continue
		}
		return resp, respBody, nil
	}
	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, fmt.Errorf("exhausted ACME retries")
}

func (c *Client) nonce(ctx context.Context) (string, error) {
	c.mu.Lock()
	if n := len(c.nonces); n > 0 {
		nonce := c.nonces[n-1]
		c.nonces = c.nonces[:n-1]
		c.mu.Unlock()
		return nonce, nil
	}
	c.mu.Unlock()

	dir, err := c.Directory(ctx)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	c.setHeaders(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", fmt.Errorf("newNonce response missing Replay-Nonce")
	}
	return nonce, nil
}

func (c *Client) captureNonce(resp *http.Response) {
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return
	}
	c.mu.Lock()
	c.nonces = append(c.nonces, nonce)
	if len(c.nonces) > 16 {
		c.nonces = c.nonces[len(c.nonces)-16:]
	}
	c.mu.Unlock()
}

func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("User-Agent", c.UserAgent)
}

func parseProblem(resp *http.Response, body []byte) error {
	var p Problem
	if err := json.Unmarshal(body, &p); err != nil || p.Type == "" {
		return fmt.Errorf("ACME HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	p.Status = resp.StatusCode
	p.RetryAfter = retryAfter(resp)
	return &p
}

func isBadNonce(resp *http.Response, body []byte) bool {
	if resp.StatusCode != http.StatusBadRequest {
		return false
	}
	var p Problem
	if err := json.Unmarshal(body, &p); err != nil {
		return false
	}
	return p.Type == ErrBadNonce
}

func isAccountDoesNotExist(err error) bool {
	p, ok := err.(*Problem)
	if !ok {
		return strings.Contains(err.Error(), "accountDoesNotExist")
	}
	return strings.Contains(p.Type, "accountDoesNotExist")
}

func retryAfter(resp *http.Response) time.Duration {
	if resp == nil {
		return 0
	}
	v := resp.Header.Get("Retry-After")
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0
		}
		return d
	}
	return 0
}

func clampARIRetry(d time.Duration) time.Duration {
	if d <= 0 {
		return 6 * time.Hour
	}
	if d < time.Minute {
		return time.Minute
	}
	if d > 12*time.Hour {
		return 12 * time.Hour
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func FindChallenge(authz *Authorization, typ string) *Challenge {
	for i := range authz.Challenges {
		if authz.Challenges[i].Type == typ {
			return &authz.Challenges[i]
		}
	}
	return nil
}
