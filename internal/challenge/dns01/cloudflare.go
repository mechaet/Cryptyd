package dns01

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const DefaultAPI = "https://api.cloudflare.com/client/v4"

type Record struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Client struct {
	Token   string
	BaseURL string
	HTTP    *http.Client
	ZoneID  string
	created []createdRecord
}

type createdRecord struct {
	ZoneID   string
	RecordID string
}

type cfResponse struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func NewClient(token, baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultAPI
	}
	return &Client{
		Token:   token,
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) TestConnection(ctx context.Context) ([]Zone, error) {
	if strings.TrimSpace(c.Token) == "" {
		return nil, fmt.Errorf("cloudflare API token is empty")
	}
	return c.ListZones(ctx)
}

func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	var zones []Zone
	page := 1
	for {
		path := fmt.Sprintf("/zones?per_page=50&page=%d", page)
		var batch []Zone
		if err := c.do(ctx, http.MethodGet, path, nil, &batch); err != nil {
			return nil, err
		}
		zones = append(zones, batch...)
		if len(batch) < 50 {
			break
		}
		page++
		if page > 20 {
			break
		}
	}
	return zones, nil
}

func (c *Client) FindZoneID(ctx context.Context, fqdn string) (string, error) {
	if c.ZoneID != "" {
		return c.ZoneID, nil
	}
	name := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(fqdn, ".")), "*.")
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		var zones []Zone
		if err := c.do(ctx, http.MethodGet, "/zones?name="+candidate, nil, &zones); err != nil {
			return "", err
		}
		for _, z := range zones {
			if strings.EqualFold(z.Name, candidate) {
				return z.ID, nil
			}
		}
	}
	return "", fmt.Errorf("no Cloudflare zone found for %s", fqdn)
}

func ChallengeName(fqdn string) string {
	name := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(fqdn, ".")), "*.")
	return "_acme-challenge." + name
}

func (c *Client) Present(ctx context.Context, fqdn, value string) error {
	zoneID, err := c.FindZoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	rec := Record{
		Type:    "TXT",
		Name:    ChallengeName(fqdn),
		Content: value,
		TTL:     60,
	}
	var created Record
	if err := c.do(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", rec, &created); err != nil {
		return err
	}
	c.created = append(c.created, createdRecord{ZoneID: zoneID, RecordID: created.ID})
	return nil
}

func (c *Client) Cleanup(ctx context.Context) error {
	var first error
	remaining := c.created[:0]
	for _, rec := range c.created {
		if rec.RecordID == "" {
			continue
		}
		if err := c.do(ctx, http.MethodDelete, "/zones/"+rec.ZoneID+"/dns_records/"+rec.RecordID, nil, nil); err != nil && first == nil {
			first = err
			remaining = append(remaining, rec)
		}
	}
	c.created = remaining
	return first
}

func (c *Client) CleanupAll(ctx context.Context, fqdn string) error {
	zoneID, err := c.FindZoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	name := ChallengeName(fqdn)
	var recs []Record
	if err := c.do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records?type=TXT&name="+name, nil, &recs); err != nil {
		return err
	}
	var first error
	for _, rec := range recs {
		if err := c.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+rec.ID, nil, nil); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (c *Client) do(ctx context.Context, method, path string, payload any, dest any) error {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var parsed cfResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("cloudflare response: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if !parsed.Success {
		msg := "cloudflare API error"
		if len(parsed.Errors) > 0 {
			msg = parsed.Errors[0].Message
		}
		return fmt.Errorf("%s", msg)
	}
	if dest != nil && len(parsed.Result) > 0 && string(parsed.Result) != "null" {
		if err := json.Unmarshal(parsed.Result, dest); err != nil {
			return err
		}
	}
	return nil
}

type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type NetResolver struct {
	Resolver *net.Resolver
}

func (n NetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r := n.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	return r.LookupTXT(ctx, name)
}

func WaitForTXT(ctx context.Context, resolver Resolver, name, value string, timeout, interval time.Duration) error {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var last error
	for {
		txts, err := resolver.LookupTXT(ctx, name)
		if err == nil {
			for _, txt := range txts {
				if strings.Trim(txt, `"`) == value {
					return nil
				}
			}
			last = fmt.Errorf("TXT %s not yet visible", name)
		} else {
			last = err
		}
		if time.Now().After(deadline) {
			if last == nil {
				last = fmt.Errorf("timed out waiting for DNS propagation of %s", name)
			}
			return last
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
