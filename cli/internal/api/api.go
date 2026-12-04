// Package api is the client for White Rabbit's CLI endpoints. It never logs request or response bodies, which
// carry session tokens and virtual credentials.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to one White Rabbit server.
type Client struct {
	Server    string // normalised origin
	HTTP      *http.Client
	UserAgent string
}

// New returns a client with sane timeouts that does not follow redirects to other hosts.
func New(server, userAgent string) *Client {
	return &Client{
		Server:    server,
		UserAgent: userAgent,
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			// A redirect could carry the Authorization header elsewhere; White Rabbit's API never redirects.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Error is a non-success answer from White Rabbit.
type Error struct {
	Status int
	Code   string `json:"error"`
	Reason string `json:"reason"`
}

func (e *Error) Error() string {
	switch {
	case e.Reason != "":
		return fmt.Sprintf("White Rabbit refused the request (%d %s: %s)", e.Status, e.Code, e.Reason)
	case e.Code != "":
		return fmt.Sprintf("White Rabbit refused the request (%d %s)", e.Status, e.Code)
	default:
		return fmt.Sprintf("White Rabbit refused the request (%d)", e.Status)
	}
}

// IsStatus reports whether err is a White Rabbit answer with the given HTTP status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

// Config is GET /api/cli/config.
type Config struct {
	FederationAudience string       `json:"federation_audience"`
	Capabilities       []Capability `json:"capabilities"`
}

type Capability struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// BunnyPermissions are the bunny.net scoped API key permissions the capability needs, e.g. "PullZone.Read".
	BunnyPermissions []string `json:"bunny_permissions"`
}

// Principal is who a session belongs to.
type Principal struct {
	Type         string   `json:"type"`
	Subject      string   `json:"subject"`
	Email        string   `json:"email,omitempty"`
	Owner        string   `json:"owner"`
	Issuer       string   `json:"issuer"`
	ClientId     string   `json:"client_id,omitempty"`
	BindingId    *int64   `json:"binding_id,omitempty"`
	Repository   string   `json:"repository,omitempty"`
	RepositoryId string   `json:"repository_id,omitempty"`
	Ref          string   `json:"ref,omitempty"`
	WorkflowRef  string   `json:"workflow_ref,omitempty"`
	RunId        string   `json:"run_id,omitempty"`
	Capabilities []string `json:"capabilities"`
	HasBunnyKey  bool     `json:"has_bunny_key"`
	// BunnyKey is "scoped", "account" (stored before scoped keys) or empty.
	BunnyKey          string     `json:"bunny_key,omitempty"`
	BunnyKeyId        string     `json:"bunny_key_id,omitempty"`
	BunnyKeyExpiresAt *time.Time `json:"bunny_key_expires_at,omitempty"`
	SessionExpiresAt  time.Time  `json:"session_expires_at"`
}

// Session is POST /api/cli/exchange.
type Session struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
	Principal   Principal `json:"principal"`
}

// Credential is POST /api/cli/credentials.
type Credential struct {
	AccessKey    string    `json:"access_key"`
	CredentialId string    `json:"credential_id"`
	ExpiresAt    time.Time `json:"expires_at"`
	Capabilities []string  `json:"capabilities"`
}

// Binding is a workload binding.
type Binding struct {
	Id                int64     `json:"id,omitempty"`
	Issuer            string    `json:"issuer"`
	Repository        string    `json:"repository"`
	RepositoryId      string    `json:"repository_id,omitempty"`
	RepositoryOwnerId string    `json:"repository_owner_id,omitempty"`
	Ref               string    `json:"ref"`
	RefPrefix         string    `json:"ref_prefix,omitempty"`
	WorkflowRef       string    `json:"workflow_ref"`
	JobWorkflowRef    string    `json:"job_workflow_ref,omitempty"`
	Environment       string    `json:"environment,omitempty"`
	Events            []string  `json:"events,omitempty"`
	Capabilities      []string  `json:"capabilities"`
	Sites             []string  `json:"sites,omitempty"`
	SitePrefix        string    `json:"site_prefix,omitempty"`
	Apps              []string  `json:"apps,omitempty"`
	AppPrefix         string    `json:"app_prefix,omitempty"`
	Description       string    `json:"description,omitempty"`
	CreatedUtc        time.Time `json:"created_utc,omitempty"`
}

func (c *Client) Config(ctx context.Context) (*Config, error) {
	var out Config
	return &out, c.do(ctx, http.MethodGet, "/api/cli/config", "", nil, &out)
}

// ExchangeCode redeems a /cli/login code with its PKCE verifier.
func (c *Client) ExchangeCode(ctx context.Context, code, verifier string) (*Session, error) {
	var out Session
	err := c.do(ctx, http.MethodPost, "/api/cli/exchange", "", map[string]string{"code": code, "code_verifier": verifier}, &out)
	return &out, err
}

func (c *Client) Exchange(ctx context.Context, subjectToken string) (*Session, error) {
	var out Session
	err := c.do(ctx, http.MethodPost, "/api/cli/exchange", "", map[string]string{"subject_token": subjectToken}, &out)
	return &out, err
}

func (c *Client) Credential(ctx context.Context, session string, capabilities []string) (*Credential, error) {
	var body any
	if len(capabilities) > 0 {
		body = map[string][]string{"capabilities": capabilities}
	}
	var out Credential
	return &out, c.do(ctx, http.MethodPost, "/api/cli/credentials", session, body, &out)
}

func (c *Client) WhoAmI(ctx context.Context, session string) (*Principal, error) {
	var out Principal
	return &out, c.do(ctx, http.MethodGet, "/api/cli/whoami", session, nil, &out)
}

func (c *Client) Revoke(ctx context.Context, session string) error {
	return c.do(ctx, http.MethodPost, "/api/cli/revoke", session, nil, nil)
}

func (c *Client) ListBindings(ctx context.Context, session string) ([]Binding, error) {
	var out []Binding
	return out, c.do(ctx, http.MethodGet, "/api/admin/bindings", session, nil, &out)
}

// BindingProblems is the server's list of reasons a binding was rejected.
type BindingProblems struct {
	Problems []string `json:"problems"`
}

func (c *Client) CreateBinding(ctx context.Context, session string, b Binding) (*Binding, error) {
	var out Binding
	return &out, c.do(ctx, http.MethodPost, "/api/admin/bindings", session, b, &out)
}

func (c *Client) DeleteBinding(ctx context.Context, session string, id int64) error {
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("/api/admin/bindings/%d", id), session, nil, nil)
}

// SetBunnyKey stores the owner's bunny.net API key. The key is sent once and never returned.
// BunnyKey is the scoped bunny.net key White Rabbit stores, with the account's ids from bunny's /user.
type BunnyKey struct {
	APIKey         string     `json:"api_key"`
	KeyId          string     `json:"key_id"`
	ExpiresUtc     *time.Time `json:"expires_utc,omitempty"`
	BunnyUserId    string     `json:"bunny_user_id"`
	BunnyAccountId string     `json:"bunny_account_id"`
}

func (c *Client) SetBunnyKey(ctx context.Context, session string, key BunnyKey) error {
	return c.do(ctx, http.MethodPut, "/api/admin/bunny-key", session, key, nil)
}

func (c *Client) RemoveBunnyKey(ctx context.Context, session string) error {
	return c.do(ctx, http.MethodDelete, "/api/admin/bunny-key", session, nil, nil)
}

// AuditEvent is one entry of GET /api/admin/audit.
type AuditEvent struct {
	Id             int64     `json:"id"`
	OccurredUtc    time.Time `json:"occurred_utc"`
	EventType      string    `json:"event_type"`
	Outcome        string    `json:"outcome"`
	Reason         string    `json:"reason,omitempty"`
	PrincipalType  string    `json:"principal_type,omitempty"`
	Subject        string    `json:"subject,omitempty"`
	Issuer         string    `json:"issuer,omitempty"`
	BindingId      *int64    `json:"binding_id,omitempty"`
	SessionId      string    `json:"session_id,omitempty"`
	CredentialId   string    `json:"credential_id,omitempty"`
	Repository     string    `json:"repository,omitempty"`
	WorkflowRef    string    `json:"workflow_ref,omitempty"`
	Ref            string    `json:"ref,omitempty"`
	RunId          string    `json:"run_id,omitempty"`
	OperationId    string    `json:"operation_id,omitempty"`
	HttpMethod     string    `json:"http_method,omitempty"`
	Path           string    `json:"path,omitempty"`
	HttpStatus     *int      `json:"http_status,omitempty"`
	UpstreamStatus *int      `json:"upstream_status,omitempty"`
	CorrelationId  string    `json:"correlation_id,omitempty"`
	Detail         string    `json:"detail,omitempty"`
}

// Audit lists the caller's own security events since a time, newest first. bindingId 0 means all.
func (c *Client) Audit(ctx context.Context, session string, since time.Time, bindingId int64, limit int) ([]AuditEvent, error) {
	q := url.Values{"since": {since.UTC().Format(time.RFC3339)}, "limit": {strconv.Itoa(limit)}}
	if bindingId != 0 {
		q.Set("binding_id", strconv.FormatInt(bindingId, 10))
	}
	var out []AuditEvent
	return out, c.do(ctx, http.MethodGet, "/api/admin/audit?"+q.Encode(), session, nil, &out)
}

// ProblemsError carries a rejected binding's problems.
type ProblemsError struct {
	Err      *Error
	Problems []string
}

func (e *ProblemsError) Error() string {
	return e.Err.Error() + ":\n  - " + strings.Join(e.Problems, "\n  - ")
}

func (e *ProblemsError) Unwrap() error { return e.Err }

func (c *Client) do(ctx context.Context, method, path, session string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Server+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if session != "" {
		req.Header.Set("Authorization", "Bearer "+session)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach White Rabbit at %s: %w", c.Server, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Status: resp.StatusCode}
		var problems BindingProblems
		_ = json.Unmarshal(data, e)
		if json.Unmarshal(data, &problems) == nil && len(problems.Problems) > 0 {
			return &ProblemsError{Err: e, Problems: problems.Problems}
		}
		return e
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unexpected answer from %s%s", c.Server, path)
	}
	return nil
}
