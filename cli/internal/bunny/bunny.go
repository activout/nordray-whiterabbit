// Package bunny calls bunny.net directly with the owner's account API key, only to create and delete the scoped API
// key White Rabbit stores. The account key itself never leaves this machine.
package bunny

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultURL is bunny.net's API; BUNNYNET_API_URL overrides it, as for BunnyCLI.
const DefaultURL = "https://api.bunny.net"

// ScopedKeyPrefix starts every scoped API key; an account API key does not.
const ScopedKeyPrefix = "bnyscpd_"

type Client struct {
	URL  string
	Key  string // the account API key
	HTTP *http.Client
}

// User is the part of GET /user White Rabbit keeps: bunny refuses /user to scoped keys.
type User struct {
	Id        string `json:"Id"`
	AccountId string `json:"AccountId"`
}

// ScopedKeyRequest is POST /apikey/scoped.
type ScopedKeyRequest struct {
	Name        string              `json:"Name"`
	Description string              `json:"Description,omitempty"`
	ValidIps    []string            `json:"ValidIps,omitempty"`
	Expiry      *time.Time          `json:"Expiry,omitempty"`
	Permissions []string            `json:"Permissions"`
	Resources   map[string][]string `json:"Resources"`
}

// ScopedKey is bunny's answer to a create: the key is shown only this once.
type ScopedKey struct {
	Id  string `json:"Id"`
	Key string `json:"Key"`
}

func (c *Client) User(ctx context.Context) (*User, error) {
	var u User
	if err := c.do(ctx, http.MethodGet, "/user", nil, &u); err != nil {
		return nil, err
	}
	if u.Id == "" || u.AccountId == "" {
		return nil, fmt.Errorf("bunny.net's /user has no Id or AccountId")
	}
	return &u, nil
}

// CreateScopedKey grants every resource of each permission's product ("PullZone.Read" -> "pullzone": ["*"]).
func (c *Client) CreateScopedKey(ctx context.Context, r ScopedKeyRequest) (*ScopedKey, error) {
	r.Resources = map[string][]string{}
	for _, p := range r.Permissions {
		product, _, _ := strings.Cut(p, ".")
		r.Resources[strings.ToLower(product)] = []string{"*"}
	}
	var k ScopedKey
	if err := c.do(ctx, http.MethodPost, "/apikey/scoped", r, &k); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(k.Key, ScopedKeyPrefix) || k.Id == "" {
		return nil, fmt.Errorf("bunny.net did not return a scoped API key")
	}
	return &k, nil
}

func (c *Client) DeleteScopedKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/apikey/scoped/"+url.PathEscape(id), nil, nil)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.URL, "/")+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("AccessKey", c.Key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("bunny.net: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		// bunny's errors ({"ErrorKey","Message"}) hold no secrets; the key is only in the request header.
		var e struct{ ErrorKey, Message string }
		_ = json.Unmarshal(data, &e)
		if e.Message != "" {
			return fmt.Errorf("bunny.net refused %s %s (%d %s: %s)", method, path, resp.StatusCode, e.ErrorKey, e.Message)
		}
		return fmt.Errorf("bunny.net refused %s %s (%d)", method, path, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
