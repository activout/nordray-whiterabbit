package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/activout/nordray-whiterabbit/cli/internal/api"
	"github.com/activout/nordray-whiterabbit/cli/internal/secrets"
)

// TestMain lets the test binary double as a fake BunnyCLI: rabbit starts it as the child process.
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_BUNNY") == "1" {
		os.Exit(fakeBunny(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeBunny reports what the child sees: its arguments, credential variables, and the result of an API call
// through BUNNYNET_API_URL, as BunnyCLI would make it.
func fakeBunny(args []string) int {
	fmt.Printf("ARGS:%s\n", strings.Join(args, " "))
	for _, name := range []string{"BUNNYNET_API_KEY", "GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "BUNNY_STORAGE_PASSWORD", "RABBIT_SERVER"} {
		fmt.Printf("ENV:%s=%s\n", name, os.Getenv(name))
	}
	code := 0
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "call" && i+1 < len(args):
			req, _ := http.NewRequest(http.MethodGet, os.Getenv("BUNNYNET_API_URL")+args[i+1], nil)
			req.Header.Set("AccessKey", os.Getenv("BUNNYNET_API_KEY"))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				fmt.Println("CALL-ERROR:", err)
				return 99
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fmt.Printf("STATUS:%d BODY:%s\n", resp.StatusCode, body)
			i++
		case args[i] == "stdin":
			data, _ := io.ReadAll(os.Stdin)
			fmt.Printf("STDIN:%s\n", data)
		case strings.HasPrefix(args[i], "exit="):
			code, _ = strconv.Atoi(strings.TrimPrefix(args[i], "exit="))
		}
	}
	return code
}

// fakeWhiteRabbit implements the CLI API and the proxy, plus a CI token endpoint.
// storedKey is what the fake server last received at /api/admin/bunny-key ("PUT key" or "DELETE ").
var storedKey string

// auditQuery is the query string of the last /api/admin/audit request.
var auditQuery url.Values

// requestedCapabilities is what the last /api/cli/credentials request asked for.
var requestedCapabilities string

func fakeWhiteRabbit(t *testing.T) *httptest.Server {
	t.Helper()
	sessions := map[string]string{"wrs_human": "human", "wrs_ci": "github_workload"}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/cli/config", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"federation_audience":"whiterabbit:test","capabilities":[{"name":"statistics.read","bunny_permissions":["PullZone.Statistics"]},`+
			`{"name":"mc.deploy","bunny_permissions":["MagicContainers.Read","MagicContainers.Update"]}]}`)
	})
	mux.HandleFunc("/idtoken", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bearer job-request-token" || r.URL.Query().Get("audience") != "whiterabbit:test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"value":"ci-id-token"}`)
	})
	var challenge string
	mux.HandleFunc("/cli/login", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		challenge = q.Get("code_challenge")
		http.Redirect(w, r, "http://127.0.0.1:"+q.Get("port")+"/callback?code=wrc_x&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/api/admin/bunny-key", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if sessions[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] != "human" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		storedKey = strings.TrimSpace(fmt.Sprint(r.Method, " ", body["api_key"], " ", body["key_id"], " ", body["bunny_account_id"], " ", body["expires_utc"]))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/cli/exchange", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] != "" {
			sum := sha256.Sum256([]byte(body["code_verifier"]))
			if body["code"] != "wrc_x" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"access_denied","reason":"code_verifier_mismatch"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "wrs_human", "expires_at": time.Now().Add(time.Hour),
				"principal": map[string]any{"type": "human", "email": "me@example.com"}})
			return
		}
		if body["subject_token"] != "ci-id-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"access_denied","reason":"no_matching_binding"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "wrs_ci", "expires_at": time.Now().Add(time.Hour),
			"principal": map[string]any{"type": "github_workload", "repository": "acme/app"}})
	})
	authed := func(r *http.Request) string {
		return sessions[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	}
	mux.HandleFunc("/api/cli/credentials", func(w http.ResponseWriter, r *http.Request) {
		if authed(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string][]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		requestedCapabilities = strings.Join(body["capabilities"], ",")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_key": "wrk_test", "credential_id": "c1", "expires_at": time.Now().Add(5 * time.Minute)})
	})
	mux.HandleFunc("/api/cli/whoami", func(w http.ResponseWriter, r *http.Request) {
		kind := authed(r)
		if kind == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": kind, "email": map[bool]string{true: "me@example.com"}[kind == "human"],
			"repository": "acme/app", "capabilities": []string{"statistics.read"}, "session_expires_at": time.Now().Add(time.Hour),
			"has_bunny_key": strings.HasPrefix(storedKey, "PUT"), "bunny_key": "scoped",
			"bunny_key_id": map[bool]string{true: "old-key"}[strings.HasPrefix(storedKey, "PUT")]})
	})
	mux.HandleFunc("/api/admin/audit", func(w http.ResponseWriter, r *http.Request) {
		if authed(r) != "human" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		auditQuery = r.URL.Query()
		_, _ = io.WriteString(w, `[
		  {"id":2,"occurred_utc":"2026-11-20T10:05:00Z","event_type":"proxy.request","outcome":"allowed","repository":"acme/app","binding_id":7,"operation_id":"core.statistics.get","http_status":200,"upstream_status":200},
		  {"id":1,"occurred_utc":"2026-11-20T10:00:00Z","event_type":"cli.exchange","outcome":"denied","reason":"no_matching_binding","principal_type":"github_workload","http_status":401}]`)
	})
	mux.HandleFunc("/proxy/api.bunny.net/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("AccessKey") != "wrk_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, r.URL.Path)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

type harness struct {
	app            *App
	stdout, stderr *bytes.Buffer
	vars           map[string]string
	server         *httptest.Server
}

func newHarness(t *testing.T) *harness {
	storedKey = ""
	server := fakeWhiteRabbit(t)
	h := &harness{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, server: server, vars: map[string]string{
		"RABBIT_CONFIG": filepath.Join(t.TempDir(), "config.json"),
		"RABBIT_SERVER": server.URL,
		"RABBIT_BUNNY":  os.Args[0],
		"FAKE_BUNNY":    "1",
		"PATH":          os.Getenv("PATH"),
		// Credentials the child must never see:
		"BUNNYNET_API_KEY":       "real-bunny-key",
		"BUNNY_STORAGE_PASSWORD": "zone-password",
	}}
	h.app = &App{
		Stdin: strings.NewReader(""), Stdout: h.stdout, Stderr: h.stderr,
		Getenv:  func(k string) string { return h.vars[k] },
		Secrets: &secrets.Memory{},
	}
	return h
}

func (h *harness) run(args ...string) int {
	h.app.Environ = nil
	for k, v := range h.vars {
		h.app.Environ = append(h.app.Environ, k+"="+v)
	}
	return h.app.Run(context.Background(), args)
}

func (h *harness) inGitHubActions() {
	h.vars["GITHUB_ACTIONS"] = "true"
	h.vars["GITHUB_TOKEN"] = "ghs_secret"
	h.vars["ACTIONS_ID_TOKEN_REQUEST_URL"] = h.server.URL + "/idtoken?api-version=2.0"
	h.vars["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "job-request-token"
}

func TestPassthroughInCI_UsesJobTokenMapsPathAndReturnsExitCode(t *testing.T) {
	h := newHarness(t)
	h.inGitHubActions()

	code := h.run("--", "call", "/v2/databases?page=1", "exit=7")

	out := h.stdout.String()
	if code != 7 {
		t.Fatalf("exit code %d, want the child's 7\nstdout: %s\nstderr: %s", code, out, h.stderr)
	}
	if !strings.Contains(out, "STATUS:200 BODY:/proxy/api.bunny.net/database/v2/databases") {
		t.Fatalf("the call did not reach White Rabbit's proxy with the /database prefix:\n%s", out)
	}
	for _, leak := range []string{"real-bunny-key", "zone-password", "ghs_secret", "job-request-token", "wrk_test", "wrs_ci", "ENV:RABBIT_SERVER=http"} {
		if strings.Contains(out, leak) {
			t.Errorf("the child saw %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "ENV:BUNNYNET_API_KEY=rabbit-local-") {
		t.Errorf("the child did not get a local key:\n%s", out)
	}
}

func TestPassthroughInteractive_PassesArgumentsUnchanged(t *testing.T) {
	h := newHarness(t)
	_ = h.app.Secrets.Set(h.server.URL, secrets.Session{Token: "wrs_human", ExpiresAt: time.Now().Add(time.Hour)})

	if code := h.run("--", "--version"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "ARGS:--version\n") {
		t.Fatalf("--version did not reach BunnyCLI:\n%s", h.stdout)
	}

	h.stdout.Reset()
	h.app.Stdin = strings.NewReader("piped input")
	if code := h.run("--", "--help", "stdin", "--", "x y"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "ARGS:--help stdin -- x y\n") || !strings.Contains(out, "STDIN:piped input") {
		t.Fatalf("arguments or stdin changed:\n%s", out)
	}
}

func TestPassthroughWithoutSession_FailsClosedWithoutStartingBunny(t *testing.T) {
	h := newHarness(t)
	code := h.run("--", "call", "/pullzone")
	if code != 1 || !strings.Contains(h.stderr.String(), "not signed in") || h.stdout.Len() != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, h.stdout, h.stderr)
	}
}

func TestPassthroughExpiredSession_FailsClosed(t *testing.T) {
	h := newHarness(t)
	_ = h.app.Secrets.Set(h.server.URL, secrets.Session{Token: "wrs_human", ExpiresAt: time.Now().Add(-time.Minute)})
	if code := h.run("--", "whoami"); code != 1 || !strings.Contains(h.stderr.String(), "expired") || h.stdout.Len() != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestPassthroughRefusesApiKey(t *testing.T) {
	h := newHarness(t)
	if code := h.run("--", "--api-key", "real", "whoami"); code != 2 || h.stdout.Len() != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestPassthroughWithoutBunny(t *testing.T) {
	h := newHarness(t)
	h.vars["RABBIT_BUNNY"] = filepath.Join(t.TempDir(), "no-such-bunny")
	if code := h.run("--", "whoami"); code != 1 || !strings.Contains(h.stderr.String(), "BunnyCLI") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestPassthroughCIWithoutTokenPermission_ExplainsTheFix(t *testing.T) {
	h := newHarness(t)
	h.vars["FORGEJO_ACTIONS"] = "true"
	if code := h.run("--", "whoami"); code != 1 || !strings.Contains(h.stderr.String(), "enable-openid-connect") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestWhoAmIInCI(t *testing.T) {
	h := newHarness(t)
	h.inGitHubActions()
	if code := h.run("auth", "whoami"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "github_workload") || !strings.Contains(h.stderr.String(), "White Rabbit "+h.server.URL) {
		t.Fatalf("stdout: %s\nstderr: %s", h.stdout, h.stderr)
	}
}

func TestForcedCIOutsideCI_Fails(t *testing.T) {
	h := newHarness(t)
	h.vars["RABBIT_AUTH"] = "ci"
	if code := h.run("auth", "whoami"); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func TestEnvironmentsAndAmbiguity(t *testing.T) {
	h := newHarness(t)
	delete(h.vars, "RABBIT_SERVER")
	if code := h.run("env", "add", "prod", "https://wr.example.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if code := h.run("env", "add", "test", "http://wr.test.example.com"); code != 1 {
		t.Fatal("plain http to a non-loopback host must be refused")
	}
	h.run("env", "add", "test", "https://wr.test.example.com")
	h.stdout.Reset()
	h.run("env", "list")
	if !strings.Contains(h.stdout.String(), "* prod") {
		t.Fatalf("the first environment should be current:\n%s", h.stdout)
	}
	h.run("env", "use", "test")
	h.stdout.Reset()
	h.run("auth", "status")
	if !strings.Contains(h.stdout.String(), "test (https://wr.test.example.com)") {
		t.Fatalf("status must show the selected environment:\n%s", h.stdout)
	}
}

func TestUsage(t *testing.T) {
	h := newHarness(t)
	if code := h.run("--help"); code != 0 || !strings.Contains(h.stdout.String(), "rabbit -- --help") {
		t.Fatal("rabbit --help is rabbit's own help")
	}
	if code := h.run("pullzones", "list"); code != 2 || !strings.Contains(h.stderr.String(), "rabbit -- pullzones") {
		t.Fatalf("unknown commands point at --: %s", h.stderr)
	}
	if code := h.run("--output", "json"); code != 2 {
		t.Fatal("unknown options before -- are errors")
	}
}

func TestLogin_BrowserCodeIsExchangedAndTheSessionSaved(t *testing.T) {
	h := newHarness(t)
	h.app.OpenBrowser = func(u string) error {
		go func() {
			if resp, err := http.Get(u); err == nil { // follows /cli/login's redirect to the loopback listener
				resp.Body.Close()
			}
		}()
		return nil
	}
	if code := h.run("auth", "login"); code != 0 || !strings.Contains(h.stdout.String(), "Signed in") {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "rabbit admin key set") {
		t.Fatalf("missing key hint: %s", h.stdout)
	}
	if s, err := h.app.Secrets.Get(h.server.URL); err != nil || s.Token != "wrs_human" {
		t.Fatalf("session not saved: %v %+v", err, s)
	}
}

// fakeBunnyAPI stands in for api.bunny.net and records what rabbit asked it to do.
func fakeBunnyAPI(t *testing.T, log *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("AccessKey") != "account-key-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		*log = append(*log, r.Method+" "+r.URL.Path+" "+string(body))
		switch r.Method + " " + r.URL.Path {
		case "GET /user":
			_, _ = io.WriteString(w, `{"Id":"user-1","AccountId":"account-1","Email":"me@example.com"}`)
		case "POST /apikey/scoped":
			_, _ = io.WriteString(w, `{"Id":"new-key","Key":"bnyscpd_secret"}`)
		case "DELETE /apikey/scoped/old-key", "DELETE /apikey/scoped/new-key":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAdminKey_CreatesAScopedKeyFromTheAccountKey(t *testing.T) {
	h := newHarness(t)
	var calls []string
	h.vars["BUNNYNET_API_URL"] = fakeBunnyAPI(t, &calls).URL
	h.vars["BUNNYNET_API_KEY"] = ""
	_ = h.app.Secrets.Set(h.server.URL, secrets.Session{Token: "wrs_human", ExpiresAt: time.Now().Add(time.Hour)})
	h.app.Stdin = strings.NewReader("  account-key-123  \nignored\n")
	if code := h.run("admin", "key", "set", "--allow-ip", "203.0.113.4"); code != 0 || storedKey != "PUT bnyscpd_secret new-key account-1 <nil>" {
		t.Fatalf("exit %d, stored %q: %s", code, storedKey, h.stderr)
	}
	if len(calls) != 2 || calls[0] != "GET /user " { // nothing to delete: no scoped key was stored before
		t.Fatalf("bunny calls: %q", calls)
	}
	var created map[string]any
	_ = json.Unmarshal([]byte(strings.TrimPrefix(calls[1], "POST /apikey/scoped ")), &created)
	if fmt.Sprint(created["Permissions"]) != "[MagicContainers.Read MagicContainers.Update PullZone.Statistics]" ||
		fmt.Sprint(created["Resources"]) != "map[magiccontainers:[*] pullzone:[*]]" ||
		fmt.Sprint(created["ValidIps"]) != "[203.0.113.4]" || created["Expiry"] != nil || created["GlobalAllow"] != nil {
		t.Fatalf("created %v", created)
	}
	for _, leak := range []string{"account-key-123", "bnyscpd_secret"} {
		if strings.Contains(h.stdout.String()+h.stderr.String(), leak) {
			t.Fatalf("output leaks %s", leak)
		}
	}

	calls = nil
	h.vars["BUNNYNET_API_KEY"] = "account-key-123"
	if code := h.run("admin", "key", "set", "--expiry", "30d"); code != 0 || !strings.Contains(storedKey, "PUT bnyscpd_secret new-key account-1 20") ||
		calls[len(calls)-1] != "DELETE /apikey/scoped/old-key " {
		t.Fatalf("exit %d, stored %q, calls %q: %s", code, storedKey, calls, h.stderr)
	}
	if code := h.run("admin", "key", "rm"); code != 0 || storedKey != "DELETE <nil> <nil> <nil> <nil>" ||
		calls[len(calls)-1] != "DELETE /apikey/scoped/old-key " {
		t.Fatalf("exit %d, stored %q, calls %q", code, storedKey, calls)
	}
}

func TestAdminKey_RefusesKeysOnTheCommandLineAndScopedKeys(t *testing.T) {
	h := newHarness(t)
	h.vars["BUNNYNET_API_KEY"] = ""
	_ = h.app.Secrets.Set(h.server.URL, secrets.Session{Token: "wrs_human", ExpiresAt: time.Now().Add(time.Hour)})
	if code := h.run("admin", "key", "set", "account-key-123"); code != 2 {
		t.Fatal("a key on the command line must be refused")
	}
	h.app.Stdin = strings.NewReader("")
	if code := h.run("admin", "key", "set"); code != 2 {
		t.Fatal("an empty key must be refused")
	}
	h.app.Stdin = strings.NewReader("bnyscpd_x\n")
	if code := h.run("admin", "key", "set"); code != 2 || !strings.Contains(h.stderr.String(), "account API key") {
		t.Fatalf("a scoped key must be refused: %s", h.stderr)
	}
	if code := h.run("admin", "key", "set", "--expiry", "yesterday"); code != 2 {
		t.Fatal("a bad expiry must be refused")
	}
}

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{"never": "<nil>", "30d": "2027-01-03 10:00:00 +0000 UTC", "1y": "2027-12-04 10:00:00 +0000 UTC",
		"2027-06-01": "2027-06-01 00:00:00 +0000 UTC"} {
		got, err := parseExpiry(in, now)
		if s := fmt.Sprint(got); err != nil || (got != nil && got.String() != want) || (got == nil && want != s) {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0d", "2020-01-01", "soon"} {
		if _, err := parseExpiry(bad, now); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestBunnyKeyStatus(t *testing.T) {
	now := time.Now()
	soon, later, past := now.Add(3*24*time.Hour), now.Add(90*24*time.Hour), now.Add(-time.Hour)
	for _, c := range []struct {
		p         api.Principal
		attention bool
		contains  string
	}{
		{api.Principal{}, true, "not set"},
		{api.Principal{HasBunnyKey: true, BunnyKey: "account"}, true, "replace it with a scoped key"},
		{api.Principal{HasBunnyKey: true, BunnyKey: "scoped", BunnyKeyId: "k"}, false, "never expires"},
		{api.Principal{HasBunnyKey: true, BunnyKey: "scoped", BunnyKeyExpiresAt: &later}, false, "expires"},
		{api.Principal{HasBunnyKey: true, BunnyKey: "scoped", BunnyKeyExpiresAt: &soon}, true, "in 3 days"},
		{api.Principal{HasBunnyKey: true, BunnyKey: "scoped", BunnyKeyExpiresAt: &past}, true, "EXPIRED"},
	} {
		got, attention := bunnyKeyStatus(&c.p, now)
		if attention != c.attention || !strings.Contains(got, c.contains) {
			t.Errorf("%+v: %q %v", c.p, got, attention)
		}
	}
}

func TestSkillInstall(t *testing.T) {
	h := newHarness(t)
	home := t.TempDir()
	h.vars["HOME"] = home
	claudeSkill := filepath.Join(home, ".claude", "skills", "rabbit", "SKILL.md")
	agentsSkill := filepath.Join(home, ".agents", "skills", "rabbit", "SKILL.md")

	if code := h.run("skill", "install"); code != 1 {
		t.Fatal("with neither ~/.claude nor ~/.agents, install must fail and point at --dir")
	}

	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := h.run("skill", "install"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	got, err := os.ReadFile(claudeSkill)
	if err != nil || !strings.HasPrefix(string(got), "---\nname: rabbit\n") {
		t.Fatalf("SKILL.md at %s: %v %q", claudeSkill, err, got)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents")); err == nil {
		t.Fatal("~/.agents must not be created when it is not in use")
	}

	if err := os.Mkdir(filepath.Join(home, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.run("skill", "install")
	if _, err := os.Stat(agentsSkill); err != nil {
		t.Fatal("an existing ~/.agents must get the skill too:", err)
	}

	h.vars["CLAUDE_CONFIG_DIR"] = t.TempDir()
	h.run("skill", "install")
	if _, err := os.Stat(filepath.Join(h.vars["CLAUDE_CONFIG_DIR"], "skills", "rabbit", "SKILL.md")); err != nil {
		t.Fatal("CLAUDE_CONFIG_DIR must be honoured:", err)
	}

	dir := filepath.Join(t.TempDir(), "agent")
	if code := h.run("skill", "install", "--dir", dir); code != 0 {
		t.Fatalf("--dir: exit %d: %s", code, h.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
		t.Fatal(err)
	}

	h.stdout.Reset()
	if code := h.run("skill", "print"); code != 0 || !bytes.Equal(h.stdout.Bytes(), got) {
		t.Fatal("skill print must write the same SKILL.md")
	}
}

func TestHomeDir_PrefersTheProfileOnWindows(t *testing.T) {
	env := map[string]string{"HOME": "/c/Users/me/msys-home", "USERPROFILE": `C:\Users\me`}
	get := func(k string) string { return env[k] }
	if got := homeDir("windows", get); got != `C:\Users\me` {
		t.Fatalf("windows: %q", got)
	}
	if got := homeDir("darwin", get); got != "/c/Users/me/msys-home" {
		t.Fatalf("darwin: %q", got)
	}
	delete(env, "USERPROFILE")
	if got := homeDir("windows", get); got != "/c/Users/me/msys-home" {
		t.Fatalf("windows without USERPROFILE falls back to HOME: %q", got)
	}
}

func TestPassthrough_RabbitCapabilitiesNarrowsTheCredential(t *testing.T) {
	h := newHarness(t)
	_ = h.app.Secrets.Set(h.server.URL, secrets.Session{Token: "wrs_human", ExpiresAt: time.Now().Add(time.Hour)})
	h.vars["RABBIT_CAPABILITIES"] = " mc.read, db.read ,"
	if code := h.run("--", "call", "/statistics"); code != 0 || requestedCapabilities != "mc.read,db.read" {
		t.Fatalf("exit %d, requested %q: %s", code, requestedCapabilities, h.stderr)
	}
	// The flag wins over the variable.
	if code := h.run("--capabilities", "statistics.read", "--", "call", "/statistics"); code != 0 || requestedCapabilities != "statistics.read" {
		t.Fatalf("exit %d, requested %q: %s", code, requestedCapabilities, h.stderr)
	}
	if code := h.run("--capabilities=dns.read,dns.write", "--", "call", "/statistics"); code != 0 || requestedCapabilities != "dns.read,dns.write" {
		t.Fatalf("exit %d, requested %q: %s", code, requestedCapabilities, h.stderr)
	}
}

func TestAdminAudit_PrintsOldestFirstAndPassesFilters(t *testing.T) {
	h := newHarness(t)
	_ = h.app.Secrets.Set(h.server.URL, secrets.Session{Token: "wrs_human", ExpiresAt: time.Now().Add(time.Hour)})
	before := time.Now()
	if code := h.run("admin", "audit", "--since", "7d", "--binding", "7", "--limit", "10"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	since, _ := time.Parse(time.RFC3339, auditQuery.Get("since"))
	if d := before.Sub(since); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour+time.Minute {
		t.Fatalf("since %v is not 7 days back", since)
	}
	if auditQuery.Get("binding_id") != "7" || auditQuery.Get("limit") != "10" {
		t.Fatalf("query %v", auditQuery)
	}
	out := h.stdout.String()
	exchange, proxy := strings.Index(out, "cli.exchange"), strings.Index(out, "proxy.request")
	if exchange < 0 || proxy < exchange || !strings.Contains(out, "no_matching_binding") || !strings.Contains(out, "acme/app #7") {
		t.Fatalf("unexpected output:\n%s", out)
	}

	h.stdout.Reset()
	if code := h.run("admin", "audit", "--json"); code != 0 || !strings.Contains(h.stdout.String(), `"event_type": "proxy.request"`) {
		t.Fatalf("exit %d: %s", code, h.stdout)
	}
	if code := h.run("admin", "audit", "--since", "yesterday"); code != 2 {
		t.Fatal("a bad --since must be a usage error")
	}
}

func TestWorkflowSnippet_FollowsThePlatformOfTheBinding(t *testing.T) {
	gh := workflowSnippet(&api.Binding{RepositoryId: "1", Ref: "refs/heads/main", Environment: "prod",
		WorkflowRef: "o/r/.github/workflows/deploy.yml@refs/heads/main"}, "https://wr.example")
	for _, want := range []string{"In o/r/.github/workflows/deploy.yml:", "id-token: write", "environment: prod", "uses: activout/setup-whiterabbit@", "server: https://wr.example", "rabbit -- "} {
		if !strings.Contains(gh, want) {
			t.Errorf("GitHub snippet lacks %q:\n%s", want, gh)
		}
	}
	fj := workflowSnippet(&api.Binding{WorkflowRef: "o/r/.forgejo/workflows/deploy.yml"}, "https://wr.example")
	if !strings.Contains(fj, "enable-openid-connect: true") || strings.Contains(fj, "id-token") ||
		!strings.Contains(fj, "uses: https://github.com/activout/setup-whiterabbit@") {
		t.Errorf("Forgejo snippet must use enable-openid-connect only, and the action by URL:\n%s", fj)
	}
}
