// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	mergefsio "github.com/jcchavezs/mergefs/io"
	"go.uber.org/zap"
)

// wafPool is a process-global pool that allows WAF instances to be shared
// across Caddy config reloads. When two consecutive configs use the same
// WAF configuration and the files it was built from are unchanged, the pool
// returns the existing WAF instead of building a new one, saving both memory
// and CPU.
var wafPool = caddy.NewUsagePool()

// wafGenerations counts, per configuration, how often its WAF had to be built
// again because a file it was built from changed. The number is part of the
// pool key, so a config that still runs the old WAF keeps it until that config
// is cleaned up. An entry is removed together with the WAF it points to.
var wafGenerations = struct {
	sync.Mutex
	byConfig map[string]uint64
}{byConfig: map[string]uint64{}}

func init() {
	caddy.RegisterModule(corazaModule{})
	httpcaddyfile.RegisterHandlerDirective("coraza_waf", parseCaddyfile)
}

// pooledWAF wraps a coraza.WAF so it can be stored in a caddy.UsagePool.
// It implements caddy.Destructor so the pool can clean it up when all
// references are released.
type pooledWAF struct {
	waf coraza.WAF

	// files is what the WAF was built from, see fileTracker.
	files *fileTracker
	// configKey and generation give the pool key, see wafPoolKey.
	configKey  string
	generation uint64
}

func (p *pooledWAF) Destruct() error {
	var err error
	if c, ok := p.waf.(io.Closer); ok {
		if cerr := c.Close(); cerr != nil {
			err = fmt.Errorf("closing WAF: %w", cerr)
		}
	}
	p.waf = nil

	wafGenerations.Lock()
	if wafGenerations.byConfig[p.configKey] == p.generation {
		delete(wafGenerations.byConfig, p.configKey)
	}
	wafGenerations.Unlock()
	return err
}

// wafPoolKey returns the pool key of a generation of the WAF of a
// configuration. The first generation uses the configuration key as it is.
func wafPoolKey(configKey string, generation uint64) string {
	if generation == 0 {
		return configKey
	}
	return fmt.Sprintf("%s-%d", configKey, generation)
}

// corazaModule is a Web Application Firewall implementation for Caddy.
type corazaModule struct {
	// deprecated
	Include []string `json:"include"`

	Directives    string `json:"directives"`
	LoadOWASPCRS  bool   `json:"load_owasp_crs"`
	TxIDReqHeader string `json:"tx_id_req_header"`

	logger  *zap.Logger
	waf     coraza.WAF
	poolKey string
}

// CaddyModule returns the Caddy module information.
func (corazaModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.waf",
		New: func() caddy.Module { return new(corazaModule) },
	}
}

// Provision implements caddy.Provisioner.
func (m *corazaModule) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger(m)
	configKey := m.computePoolKey()

	wafGenerations.Lock()
	generation := wafGenerations.byConfig[configKey]
	wafGenerations.Unlock()

	// rebuilding is set once a pooled WAF was found to be built from other files
	rebuilding := false
	for ; ; generation++ {
		poolKey := wafPoolKey(configKey, generation)

		val, loaded, err := wafPool.LoadOrNew(poolKey, func() (caddy.Destructor, error) {
			waf, files, err := m.buildWAF()
			if err != nil {
				return nil, err
			}
			return &pooledWAF{waf: waf, files: files, configKey: configKey, generation: generation}, nil
		})
		if err != nil {
			if rebuilding {
				return fmt.Errorf("building a new WAF after a file changed: %w", err)
			}
			return err
		}
		pooled := val.(*pooledWAF)

		if loaded && pooled.files.changed() {
			// The WAF was built from other file contents. It stays with the
			// configs that still use it, this one moves to the next generation.
			if _, err := wafPool.Delete(poolKey); err != nil {
				return fmt.Errorf("releasing the WAF built from changed files: %w", err)
			}
			m.logger.Info("a file of the pooled WAF changed, not reusing it")
			rebuilding = true
			continue
		}

		wafGenerations.Lock()
		if wafGenerations.byConfig[configKey] < generation {
			wafGenerations.byConfig[configKey] = generation
		}
		wafGenerations.Unlock()

		m.poolKey = poolKey
		m.waf = pooled.waf
		if loaded {
			m.logger.Info("reusing existing WAF instance from pool")
		}
		return nil
	}
}

// buildWAF creates a new coraza.WAF from the module's configuration. The
// returned tracker knows every file on disk the WAF was built from.
func (m *corazaModule) buildWAF() (coraza.WAF, *fileTracker, error) {
	config := coraza.NewWAFConfig().
		WithErrorCallback(newErrorCb(m.logger)).
		WithDebugLogger(newLogger(m.logger))

	// Embedded files never change, so only the files read from disk are tracked.
	files := newFileTracker(mergefsio.OSFS)
	if m.LoadOWASPCRS {
		config = config.WithRootFS(mergefs.Merge(coreruleset.FS, corazaconf.FS, files))
	} else {
		config = config.WithRootFS(files)
	}

	if m.Directives != "" {
		config = config.WithDirectives(m.Directives)
	}

	if len(m.Include) > 0 {
		m.logger.Warn("'include' field is deprecated, please use the Include directive inside 'directives' field instead")
		for _, file := range m.Include {
			if strings.Contains(file, "*") {
				m.logger.Debug("Preparing to expand glob", zap.String("pattern", file))
				// we get files as expandables globs (with wildcard patterns)
				fs, err := files.Glob(file)
				if err != nil {
					return nil, nil, err
				}
				m.logger.Debug("Glob expanded", zap.String("pattern", file), zap.Strings("files", fs))
				for _, f := range fs {
					config = config.WithDirectivesFromFile(f)
				}
			} else {
				m.logger.Debug("File was not a pattern, compiling it", zap.String("file", file))
				config = config.WithDirectivesFromFile(file)
			}
		}
	}

	waf, err := coraza.NewWAF(config)
	if err != nil {
		return nil, nil, err
	}
	return waf, files, nil
}

// computePoolKey returns a deterministic key derived from the configuration
// fields that affect WAF construction. Two modules with identical configs
// will produce the same key, enabling WAF reuse across reloads.
func (m *corazaModule) computePoolKey() string {
	h := sha256.New()
	h.Write([]byte(m.Directives))
	h.Write([]byte{0}) // separator

	sorted := make([]string, len(m.Include))
	copy(sorted, m.Include)
	sort.Strings(sorted)
	for _, inc := range sorted {
		h.Write([]byte(inc))
		h.Write([]byte{0})
	}

	if m.LoadOWASPCRS {
		h.Write([]byte("crs"))
	}
	return fmt.Sprintf("coraza-waf-%x", h.Sum(nil))
}

// Validate implements caddy.Validator.
func (m *corazaModule) Validate() error {
	return nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *corazaModule) Cleanup() error {
	_, err := wafPool.Delete(m.poolKey)
	return err
}

// interruptionError describes a WAF interruption. Caddy exposes the message as
// {http.error.message}, so error handlers can tell WAF blocks apart from
// application errors and see which rule fired.
func interruptionError(it *types.Interruption) error {
	return fmt.Errorf("interruption triggered by rule %d (%s)", it.RuleID, it.Action)
}

// isValidTxID reports whether s is acceptable as a transaction ID supplied by
// an upstream proxy. Coraza's concurrent audit log writer interpolates the
// transaction ID into a file path, so anything outside a conservative
// alphanumeric set is rejected to keep a spoofed header from escaping the
// audit log directory or forging log lines.
func isValidTxID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// ServeHTTP implements caddyhttp.MiddlewareHandler.
func (m corazaModule) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	id := randomString(16)
	if header := strings.TrimSpace(m.TxIDReqHeader); header != "" {
		if candidate := strings.TrimSpace(r.Header.Get(header)); isValidTxID(candidate) {
			id = candidate
		}
	}

	tx := m.waf.NewTransactionWithID(id)
	defer func() {
		tx.ProcessLogging()
		if err := tx.Close(); err != nil {
			m.logger.Warn("Failed to close the transaction", zap.String("tx_id", tx.ID()), zap.Error(err))
		}
	}()

	// Early return, Coraza is not going to process any rule
	if tx.IsRuleEngineOff() {
		// response writer is not going to be wrapped, but used as-is
		// to generate the response
		return next.ServeHTTP(w, r)
	}

	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("http.transaction_id", id)

	server := r.Context().Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
	caddyhttp.PrepareRequest(r, repl, w, server)

	// ProcessRequest is just a wrapper around ProcessConnection, ProcessURI,
	// ProcessRequestHeaders and ProcessRequestBody.
	// It fails if any of these functions returns an error and it stops on interruption.
	if it, err := processRequest(tx, r); err != nil {
		return caddyhttp.HandlerError{
			StatusCode: http.StatusInternalServerError,
			ID:         tx.ID(),
			Err:        err,
		}
	} else if it != nil {
		m.logViolation(r, tx, it)
		return caddyhttp.HandlerError{
			StatusCode: obtainStatusCodeFromInterruptionOrDefault(it, http.StatusOK),
			ID:         tx.ID(),
			Err:        interruptionError(it),
		}
	}

	ww, processResponse := wrap(w, r, tx)

	// We continue with the other middlewares by catching the response
	err := next.ServeHTTP(ww, r)
	if err == nil {
		err = processResponse(tx, r)
	}
	// The request phases did not interrupt, so any interruption now comes from
	// the response phases (3/4). The interceptor already sent the status code;
	// here we only make sure it is logged like a request-phase block.
	if it := tx.Interruption(); it != nil {
		m.logViolation(r, tx, it)
	}
	return err
}

func (m corazaModule) logViolation(r *http.Request, tx types.Transaction, it *types.Interruption) {
	client, _ := getClientAddress(r)
	m.logger.Error("WAF rule violation detected",
		zap.String("hostname", r.Host),
		zap.String("uri", r.RequestURI),
		zap.String("client_ip", client),
		zap.String("unique_id", tx.ID()),
		zap.Int("rule_id", it.RuleID),
		zap.String("action", it.Action),
	)
}

// Unmarshal Caddyfile implements caddyfile.Unmarshaler.
func (m *corazaModule) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.Err("expected token following filter")
	}
	m.Include = []string{}
	for d.NextBlock(0) {
		key := d.Val()
		switch key {
		case "load_owasp_crs":
			if d.NextArg() {
				return d.ArgErr()
			}
			m.LoadOWASPCRS = true
		case "directives", "include":
			var value string
			if !d.Args(&value) {
				// not enough args
				return d.ArgErr()
			}

			if d.NextArg() {
				// too many args
				return d.ArgErr()
			}

			switch key {
			case "include":
				m.Include = append(m.Include, value)
			case "directives":
				m.Directives = value
			}
		case "tx_id_req_header":
			var value string
			if !d.Args(&value) {
				// not enough args
				return d.ArgErr()
			}

			if d.NextArg() {
				// too many args
				return d.ArgErr()
			}

			m.TxIDReqHeader = value
		default:
			return d.Errf("invalid key %q", key)
		}
	}

	return nil
}

// parseCaddyfile unmarshals tokens from h into a new Middleware.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m corazaModule
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return m, err
}

func newErrorCb(logger *zap.Logger) func(types.MatchedRule) {
	return func(mr types.MatchedRule) {
		logMsg := mr.ErrorLog()
		switch mr.Rule().Severity() {
		case types.RuleSeverityEmergency,
			types.RuleSeverityAlert,
			types.RuleSeverityCritical,
			types.RuleSeverityError:
			logger.Error(logMsg)
		case types.RuleSeverityWarning:
			logger.Warn(logMsg)
		case types.RuleSeverityNotice:
			logger.Info(logMsg)
		case types.RuleSeverityInfo:
			logger.Info(logMsg)
		case types.RuleSeverityDebug:
			logger.Debug(logMsg)
		default:
			logger.Warn(logMsg)
		}
	}
}

// Interface guards
var (
	_ caddy.Provisioner           = (*corazaModule)(nil)
	_ caddy.Validator             = (*corazaModule)(nil)
	_ caddy.CleanerUpper          = (*corazaModule)(nil)
	_ caddyhttp.MiddlewareHandler = (*corazaModule)(nil)
	_ caddyfile.Unmarshaler       = (*corazaModule)(nil)
)
