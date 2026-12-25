// Copyright 2023 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/stretchr/testify/require"
)

func TestHTTP(t *testing.T) {
	cfg := coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS "456" "id:1,phase:2,deny,status:403"
	`)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Error(err)
	}
	tx := waf.NewTransaction()
	// we build a sample POST request
	r, err := http.NewRequest("POST", "/sample.php", strings.NewReader("test=456"))
	if err != nil {
		t.Error(err)
	}
	r.Header.Add("Content-Type", "x-www-form-urlencoded")
	it, err := processRequest(tx, r)
	if err != nil {
		t.Error(err)
	}
	if it != nil {
		t.Error("transaction should be interrupted")
	}
}

func TestProcessRequestWithTransferEncoding(t *testing.T) {
	cfg := coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Transfer-Encoding "chunked" "id:100,phase:1,deny,status:403"
	`)
	waf, err := coraza.NewWAF(cfg)
	require.NoError(t, err)

	tx := waf.NewTransaction()
	defer tx.Close()

	r, err := http.NewRequest("POST", "/test", strings.NewReader("test body"))
	require.NoError(t, err)
	r.TransferEncoding = []string{"chunked"}

	it, err := processRequest(tx, r)
	require.NoError(t, err)
	require.NotNil(t, it, "expected interruption from Transfer-Encoding rule")
	require.Equal(t, 403, it.Status)
}

func TestProcessRequestMultipleTransferEncodings(t *testing.T) {
	// Multiple Transfer-Encoding values are a classic HTTP request smuggling vector (TE.TE attacks).
	// All values should be forwarded to the WAF.
	waf, _ := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(`
SecRule REQUEST_HEADERS:Transfer-Encoding "@contains identity" "id:1,phase:1,deny"
`))
	tx := waf.NewTransaction()

	req, _ := http.NewRequest("GET", "https://www.coraza.io/test", nil)
	req.TransferEncoding = []string{"chunked", "identity"}

	it, err := processRequest(tx, req)
	require.NoError(t, err)
	require.NotNil(t, it, "Expected interruption: second Transfer-Encoding value should be processed")
	require.Equal(t, 1, it.RuleID, "Expected rule 1 to be triggered")
	require.NoError(t, tx.Close())
}

func TestParseServerName(t *testing.T) {
	require.Equal(t, "www.example.com", parseServerName("www.example.com"))
	require.Equal(t, "1.2.3.4", parseServerName("1.2.3.4:80"))
	require.Equal(t, "::1", parseServerName("[::1]:8080"))
	require.Equal(t, "[::1]", parseServerName("[::1]"))
	require.Equal(t, "", parseServerName(""))
}

func TestProcessRequestEdgeCases(t *testing.T) {
	newWAFWithBodyAccess := func(t *testing.T) coraza.WAF {
		t.Helper()
		cfg := coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
`)
		waf, err := coraza.NewWAF(cfg)
		require.NoError(t, err)
		return waf
	}

	t.Run("nil body with body access", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("POST", "/test", nil)
		require.NoError(t, err)
		req.Host = "example.com"

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})

	t.Run("http.NoBody with body access", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("POST", "/test", http.NoBody)
		require.NoError(t, err)
		req.Host = "example.com"

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})

	t.Run("empty Host", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("GET", "/test", nil)
		require.NoError(t, err)
		req.Host = ""

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})

	t.Run("IPv6 host with port", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("GET", "/test", nil)
		require.NoError(t, err)
		req.Host = "[::1]:8080"

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})

	t.Run("multiple values for same header", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("GET", "/test", nil)
		require.NoError(t, err)
		req.Host = "example.com"
		req.Header.Add("X-Multi", "a")
		req.Header.Add("X-Multi", "b")

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})

	t.Run("HTTP/1.0 protocol", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("GET", "/test", nil)
		require.NoError(t, err)
		req.Proto = "HTTP/1.0"
		req.Host = "example.com"

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})

	t.Run("GET with no body and body access on", func(t *testing.T) {
		waf := newWAFWithBodyAccess(t)
		tx := waf.NewTransaction()
		defer tx.Close()

		req, err := http.NewRequest("GET", "/test", nil)
		require.NoError(t, err)
		req.Host = "example.com"

		it, err := processRequest(tx, req)
		require.NoError(t, err)
		require.Nil(t, it)
	})
}

func captureTxVar(t *testing.T, variable string, req *http.Request) string {
	t.Helper()

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(
		"SecRuleEngine On\nSecRule " + variable + ` "@unconditionalMatch" "id:1,phase:1,pass,nolog"`,
	))
	require.NoError(t, err)

	tx := waf.NewTransaction()
	defer func() {
		require.NoError(t, tx.Close())
	}()

	_, err = processRequest(tx, req)
	require.NoError(t, err)

	matched := tx.MatchedRules()
	require.Len(t, matched, 1)
	datas := matched[0].MatchedDatas()
	require.Len(t, datas, 1)
	return datas[0].Value()
}

func TestProcessRequestKeepsTargetAsReceived(t *testing.T) {
	tests := map[string]struct {
		method string
		target string
		want   string
	}{
		"client escapes":    {http.MethodGet, "/a%2Fb/x?c=%2F", "/a%2Fb/x?c=%2F"},
		"raw byte in path":  {http.MethodGet, "/a%2Fb/^?c=%2F", "/a%2Fb/^?c=%2F"},
		"escaped hash":      {http.MethodGet, "/a%2Fb/%23^", "/a%2Fb/%23^"},
		"plain path":        {http.MethodGet, "/plain/path?x=1", "/plain/path?x=1"},
		"escape after byte": {http.MethodGet, "/^/admin%2fusers", "/^/admin%2fusers"},
		"connect authority": {http.MethodConnect, "shop.example:443", "shop.example:443"},
		"connect with path": {http.MethodConnect, "shop.example:443/admin?x=1", "shop.example:443/admin?x=1"},
		"connect with //":   {http.MethodConnect, "//x/y", "//x/y"},
		"connect userinfo":  {http.MethodConnect, "x@/admin", "x@/admin"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			require.Equal(t, tc.want, captureTxVar(t, "REQUEST_URI_RAW", req))
		})
	}

	t.Run("raw hash in RawPath is escaped before ProcessURI", func(t *testing.T) {
		req := &http.Request{
			Method: http.MethodGet,
			Proto:  "HTTP/1.1",
			Host:   "shop.example",
			URL:    &url.URL{Path: "/a/b/#^", RawPath: "/a%2Fb/#^", RawQuery: "x=1"},
		}
		require.Equal(t, "/a%2Fb/%23^?x=1", captureTxVar(t, "REQUEST_URI_RAW", req))
		require.Equal(t, "/a/b/#^", captureTxVar(t, "REQUEST_FILENAME", req))
	})

	t.Run("mismatched RawPath falls back to Path", func(t *testing.T) {
		req := &http.Request{
			Method: http.MethodGet,
			Proto:  "HTTP/1.1",
			Host:   "shop.example",
			URL:    &url.URL{Path: "/admin", RawPath: "/public"},
		}
		require.Equal(t, "/admin", captureTxVar(t, "REQUEST_URI_RAW", req))
		require.Equal(t, "/admin", captureTxVar(t, "REQUEST_FILENAME", req))
	})

	t.Run("invalid escape in RawPath falls back to Path", func(t *testing.T) {
		req := &http.Request{
			Method: http.MethodGet,
			Proto:  "HTTP/1.1",
			Host:   "shop.example",
			URL:    &url.URL{Path: "/a/b", RawPath: "/a%zzb"},
		}
		require.Equal(t, "/a/b", captureTxVar(t, "REQUEST_URI_RAW", req))
		require.Equal(t, "/a/b", captureTxVar(t, "REQUEST_FILENAME", req))
	})
}

func TestProcessRequestFilenameMatchesURLPath(t *testing.T) {
	tests := map[string]struct {
		line     string
		filename string
	}{
		"origin form":                  {"GET /a/b?x=1 HTTP/1.1", "/a/b"},
		"origin form double slash":     {"GET //a/b HTTP/1.1", "//a/b"},
		"absolute form":                {"GET http://example.com/a/b HTTP/1.1", "/a/b"},
		"absolute form without host":   {"GET http:/a/b HTTP/1.1", "/a/b"},
		"escaped slash after scheme":   {"GET http:/%2F.git/config HTTP/1.1", "//.git/config"},
		"escaped slash and raw caret":  {"GET http:/%2F.git/config/^/.. HTTP/1.1", "//.git/config/^/.."},
		"escaped slash and raw brace":  {"GET https:/%2Fadmin/{ HTTP/1.1", "//admin/{"},
		"escaped slash, encoded caret": {"GET http:/%2F.git/config/%5E/.. HTTP/1.1", "//.git/config/^/.."},
		"empty authority, raw caret":   {"GET http:////a/^ HTTP/1.1", "//a/^"},
		"options star":                 {"OPTIONS * HTTP/1.1", "*"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(tc.line + "\r\nHost: shop.example\r\n\r\n")))
			require.NoError(t, err)

			got := captureTxVar(t, "REQUEST_FILENAME", req)
			require.Equal(t, tc.filename, got)
			require.Equal(t, req.URL.Path, got)
		})
	}

	t.Run("OmitHost with leading double slash", func(t *testing.T) {
		req := &http.Request{
			Method: http.MethodGet,
			Proto:  "HTTP/1.1",
			Host:   "shop.example",
			URL:    &url.URL{Scheme: "http", OmitHost: true, Path: "//.git/config"},
		}
		got := captureTxVar(t, "REQUEST_FILENAME", req)
		require.Equal(t, "//.git/config", got)
		require.Equal(t, req.URL.Path, got)
	})
}
