package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"
)

const (
	approvalWindow  = 60 * time.Second
	executionWindow = 15 * time.Second
	argumentLimit   = 16 * 1024
	outputLimit     = 256 * 1024
)

type rule struct {
	Action       string   `json:"action"`
	ReviewFields []string `json:"review_fields,omitempty"`
}

var environmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type policy struct {
	Server      string          `json:"server"`
	Mode        string          `json:"mode,omitempty"`
	Isolation   isolationConfig `json:"isolation,omitempty"`
	Command     string          `json:"command"`
	Args        []string        `json:"args"`
	Directory   string          `json:"directory,omitempty"`
	EnvFromHost []string        `json:"env_from_host,omitempty"`
	Tools       map[string]rule `json:"tools"`
}

func loadPolicy(path string) (policy, [32]byte, error) {
	var p policy
	data, err := os.ReadFile(path)
	if err != nil {
		return p, [32]byte{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&p); err != nil {
		return p, [32]byte{}, err
	}
	if decoder.Decode(new(any)) != io.EOF || p.Server == "" || !filepath.IsAbs(p.Command) {
		return p, [32]byte{}, errors.New("invalid policy: expected one object, a server name and an absolute command path")
	}
	if p.Mode == "" {
		p.Mode = "pilot"
	}
	if err := validateIsolationConfig(p.Mode, p.Isolation); err != nil {
		return p, [32]byte{}, err
	}
	if p.Directory != "" && !filepath.IsAbs(p.Directory) {
		return p, [32]byte{}, errors.New("upstream directory must be absolute")
	}
	for _, name := range p.EnvFromHost {
		if !environmentName.MatchString(name) {
			return p, [32]byte{}, errors.New("invalid upstream environment variable name")
		}
	}
	for name, rule := range p.Tools {
		if name == "" || !slices.Contains([]string{"allow", "approve", "block"}, rule.Action) {
			return p, [32]byte{}, errors.New("invalid tool rule")
		}
	}
	return p, sha256.Sum256(data), nil
}

func openStore(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("state directory must be owned by the operator with permissions 0700")
	}
	location := url.URL{Scheme: "file", Path: filepath.Join(dir, "gateway.sqlite"), RawQuery: "_pragma=busy_timeout(3000)&_pragma=synchronous(FULL)&_pragma=secure_delete(ON)"}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS tool_pins (
 server TEXT NOT NULL, tool TEXT NOT NULL, digest TEXT NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(server,tool)
 );
 CREATE TABLE IF NOT EXISTS calls (
 id INTEGER PRIMARY KEY, session TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL,
 rule TEXT NOT NULL, policy TEXT NOT NULL, state TEXT NOT NULL, summary TEXT NOT NULL, deadline INTEGER NOT NULL
 );
 CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY, call_id INTEGER NOT NULL, at TEXT NOT NULL, state TEXT NOT NULL
 );
 CREATE TRIGGER IF NOT EXISTS audit_insert AFTER INSERT ON calls BEGIN
 INSERT INTO audit(call_id,at,state) VALUES(new.id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),new.state);
 END;
 CREATE TRIGGER IF NOT EXISTS audit_update AFTER UPDATE OF state ON calls WHEN new.state <> old.state BEGIN
 INSERT INTO audit(call_id,at,state) VALUES(new.id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),new.state);
 END;`)
	if err == nil {
		err = migratePins(db)
	}
	if err == nil {
		err = os.Chmod(filepath.Join(dir, "gateway.sqlite"), 0600)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func change(db *sql.DB, id int64, from, to string, checkDeadline bool) (bool, error) {
	result, err := db.Exec(`UPDATE calls SET state=?, summary=CASE WHEN ?='pending' THEN summary ELSE '{}' END
 WHERE id=? AND state=? AND (NOT ? OR deadline>unixepoch('now','subsec')*1000)`, to, to, id, from, checkDeadline)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (g *gateway) catalog(ctx context.Context) (map[string]*mcp.Tool, error) {
	catalog := map[string]*mcp.Tool{}
	for tool, err := range g.upstream.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		if _, exists := catalog[tool.Name]; exists {
			return nil, errors.New("duplicate upstream tool")
		}
		if len(catalog) >= 256 {
			return nil, errors.New("upstream catalog too large")
		}
		catalog[tool.Name] = tool
	}
	return catalog, nil
}

type gateway struct {
	db         *sql.DB
	upstream   *mcp.ClientSession
	policy     policy
	revision   [32]byte
	session    string
	policyPath string
	tools      map[string]*mcp.Tool
}

func toolError(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: message}}}
}

func filterOutput(response *mcp.CallToolResult) (*mcp.CallToolResult, bool) {
	if response == nil {
		return nil, false
	}
	filtered := &mcp.CallToolResult{IsError: response.IsError, StructuredContent: response.StructuredContent}
	for _, content := range response.Content {
		text, ok := content.(*mcp.TextContent)
		if !ok {
			return nil, false
		}
		filtered.Content = append(filtered.Content, &mcp.TextContent{Text: text.Text})
	}
	encoded, err := json.Marshal(filtered)
	return filtered, err == nil && len(encoded) <= outputLimit
}

func fingerprint(tool *mcp.Tool) [32]byte {
	data, _ := json.Marshal(tool)
	return sha256.Sum256(data)
}

func validArgs(tool *mcp.Tool, raw json.RawMessage) (map[string]any, bool) {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var args map[string]any
	if len(raw) > argumentLimit || json.Unmarshal(raw, &args) != nil || args == nil {
		return nil, false
	}
	data, err := json.Marshal(tool.InputSchema)
	if err != nil {
		return nil, false
	}
	var schema *jsonschema.Schema
	if json.Unmarshal(data, &schema) != nil || schema == nil {
		return nil, false
	}
	resolved, err := schema.Resolve(nil)
	if err != nil || resolved.Validate(args) != nil {
		return nil, false
	}
	return args, true
}

func reviewSummary(args map[string]any, fields []string) string {
	summary := map[string]any{}
	for _, field := range fields {
		switch value := args[field].(type) {
		case string:
			if len(value) <= 120 {
				summary[field] = value
			}
		case float64, bool:
			summary[field] = value
		}
	}
	result, _ := json.Marshal(summary)
	return string(result)
}

func (g *gateway) call(ctx context.Context, req *mcp.CallToolRequest) *mcp.CallToolResult {
	name := req.Params.Name
	rule := g.policy.Tools[name]
	if rule.Action == "" {
		rule.Action = "block"
	}
	tool := g.tools[name]
	state, summary := "blocked", "{}"
	var args map[string]any
	if tool != nil {
		var valid bool
		args, valid = validArgs(tool, req.Params.Arguments)
		switch {
		case !valid:
			state = "invalid"
		case rule.Action == "approve":
			state = "pending"
			summary = reviewSummary(args, rule.ReviewFields)
		case rule.Action == "allow":
			state = "allowed"
		}
	}
	_, rev, err := loadPolicy(g.policyPath)
	if err != nil || rev != g.revision {
		state, summary = "policy_changed", "{}"
	}
	deadline := time.Now().Add(approvalWindow)
	result, err := g.db.ExecContext(ctx, `INSERT INTO calls(session,server,tool,rule,policy,state,summary,deadline)
 VALUES(?,?,?,?,?,?,?,?)`, g.session, g.policy.Server, name, rule.Action, fmt.Sprintf("%x", g.revision), state, summary, deadline.UnixMilli())
	if err != nil {
		return toolError("Audit unavailable. Call blocked.")
	}
	id, err := result.LastInsertId()
	if err != nil {
		return toolError("Audit unavailable. Call blocked.")
	}

	if state == "pending" {
		var waitErr error
		state, waitErr = g.wait(ctx, id, deadline)
		if waitErr != nil {
			return toolError("Approval unavailable. Call blocked.")
		}
	}
	if state != "allowed" && state != "approved" {
		return toolError(fmt.Sprintf("Gateway decision: %s (request %d)", state, id))
	}

	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	current, err := g.catalog(checkCtx)
	cancel()
	_, rev, policyErr := loadPolicy(g.policyPath)
	switch {
	case ctx.Err() != nil:
		return g.finish(id, state, "cancelled")
	case policyErr != nil || rev != g.revision:
		return g.finish(id, state, "policy_changed")
	case err != nil:
		return g.finish(id, state, "upstream_unavailable")
	case current[name] == nil || fingerprint(current[name]) != fingerprint(tool):
		return g.finish(id, state, "tool_changed")
	}

	sent, err := change(g.db, id, state, "dispatching", state == "approved")
	if err != nil {
		return toolError("Audit unavailable. Call blocked.")
	}
	if !sent {
		return g.finish(id, state, "expired")
	}
	if ctx.Err() != nil {
		return g.finish(id, "dispatching", "cancelled")
	}
	invokeCtx, cancel := context.WithTimeout(ctx, executionWindow)
	response, err := g.upstream.CallTool(invokeCtx, &mcp.CallToolParams{Name: name, Arguments: args})
	cancel()
	if err != nil || response == nil {
		return g.finish(id, "dispatching", "indeterminate")
	}
	response, ok := filterOutput(response)
	if !ok {
		return g.finish(id, "dispatching", "output_blocked")
	}
	if response.IsError {
		return g.finish(id, "dispatching", "tool_error")
	}
	if ok, err := change(g.db, id, "dispatching", "succeeded", false); err != nil || !ok {
		return toolError("Outcome could not be recorded. Inspect audit before retrying.")
	}
	return response
}

func (g *gateway) finish(id int64, from, to string) *mcp.CallToolResult {
	if ok, err := change(g.db, id, from, to, false); err != nil || !ok {
		return toolError("Outcome could not be recorded. Inspect audit before retrying.")
	}
	return toolError(fmt.Sprintf("Gateway decision: %s (request %d)", to, id))
}

func (g *gateway) wait(ctx context.Context, id int64, deadline time.Time) (string, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var state string
		if err := g.db.QueryRow("SELECT state FROM calls WHERE id=?", id).Scan(&state); err != nil {
			return "", err
		}
		outcome := ""
		if ctx.Err() != nil {
			outcome = "cancelled"
		} else if !time.Now().Before(deadline) {
			outcome = "expired"
		}
		if outcome != "" && (state == "pending" || state == "approved") {
			changed, err := change(g.db, id, state, outcome, false)
			if err != nil {
				return "", err
			}
			if changed {
				return outcome, nil
			}
			continue
		}
		if state != "pending" {
			return state, nil
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func acquireStateLock(dir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another gateway is serving this state directory")
	}
	return lock, nil
}

func recoverCalls(db *sql.DB) error {
	_, err := db.Exec(`UPDATE calls SET state=CASE WHEN state='dispatching' THEN 'indeterminate' ELSE 'expired' END,summary='{}'
 WHERE state IN ('dispatching','pending','approved','allowed')`)
	return err
}

func buildGateway(ctx context.Context, db *sql.DB, p policy, revision [32]byte, path string) (*mcp.Server, *mcp.ClientSession, error) {
	command := exec.CommandContext(ctx, p.Command, p.Args...)
	command.Dir = p.Directory
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	for _, name := range p.EnvFromHost {
		if value, present := os.LookupEnv(name); present {
			command.Env = slices.DeleteFunc(command.Env, func(entry string) bool {
				return strings.HasPrefix(entry, name+"=")
			})
			command.Env = append(command.Env, name+"="+value)
		}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "mcp-security-gateway", Version: "0.2.0"}, nil)
	setupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	upstream, err := client.Connect(setupCtx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		return nil, nil, errors.New("could not connect to configured MCP server")
	}
	g := gateway{db: db, upstream: upstream, policy: p, revision: revision, session: fmt.Sprintf("%x", time.Now().UnixNano()), policyPath: path, tools: map[string]*mcp.Tool{}}
	catalog, err := g.catalog(setupCtx)
	if err != nil {
		upstream.Close()
		return nil, nil, errors.New("could not read upstream tool catalog")
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "mcp-security-gateway", Version: "0.2.0"}, nil)
	for name, tool := range catalog {
		action := p.Tools[name].Action
		if action == "allow" || action == "approve" {
			schema, ok := tool.InputSchema.(map[string]any)
			if !ok || schema["type"] != "object" {
				continue
			}
			digest := fmt.Sprintf("%x", fingerprint(tool))
			confirmed, err := observeTool(db, p.Server, name, digest)
			if err != nil {
				upstream.Close()
				return nil, nil, err
			}
			if !confirmed {
				fmt.Fprintf(os.Stderr, "Tool definition requires exact operator confirmation: server=%s tool=%s digest=%s\n", p.Server, name, digest)
				continue
			}
			g.tools[name] = tool
			server.AddTool(&mcp.Tool{Name: name, Description: tool.Description, InputSchema: tool.InputSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return g.call(ctx, req), nil
			})
		}
	}
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				return g.call(ctx, req.(*mcp.CallToolRequest)), nil
			}
			return next(ctx, method, req)
		}
	})
	return server, upstream, nil
}

func serve(ctx context.Context, db *sql.DB, dir, path string, p policy, revision [32]byte) error {
	if p.Mode != "pilot" {
		return errors.New("hardened policy refuses stdio serve; run daemon and configure clients through connect")
	}
	lock, err := acquireStateLock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := recoverCalls(db); err != nil {
		return err
	}
	server, upstream, err := buildGateway(ctx, db, p, revision, path)
	if err != nil {
		return err
	}
	defer upstream.Close()
	return server.Run(ctx, &mcp.StdioTransport{})
}

func daemon(ctx context.Context, db *sql.DB, dir, path string, p policy, revision [32]byte) error {
	if p.Mode != "hardened" {
		return errors.New("daemon requires a hardened policy")
	}
	if err := validateHardenedRuntime(p, path, dir); err != nil {
		return err
	}
	lock, err := acquireStateLock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := recoverCalls(db); err != nil {
		return err
	}
	server, upstream, err := buildGateway(ctx, db, p, revision, path)
	if err != nil {
		return err
	}
	defer upstream.Close()
	agentListener, err := listenIsolated(p.Isolation.TransportSocket, p.Isolation.ServiceUID, p.Isolation.AgentGID)
	if err != nil {
		return err
	}
	defer func() {
		agentListener.Close()
		os.Remove(p.Isolation.TransportSocket)
	}()
	operatorListener, err := listenIsolated(p.Isolation.OperatorSocket, p.Isolation.ServiceUID, p.Isolation.OperatorGID)
	if err != nil {
		return err
	}
	defer func() {
		operatorListener.Close()
		os.Remove(p.Isolation.OperatorSocket)
	}()
	errs := make(chan error, 2)
	go func() {
		for {
			conn, acceptErr := agentListener.AcceptUnix()
			if acceptErr != nil {
				errs <- acceptErr
				return
			}
			go func(conn *net.UnixConn) {
				session, connectErr := server.Connect(ctx, &mcp.IOTransport{Reader: conn, Writer: conn}, nil)
				if connectErr == nil {
					connectErr = session.Wait()
				}
				if connectErr != nil && ctx.Err() == nil {
					fmt.Fprintln(os.Stderr, "agent connection closed:", connectErr)
				}
			}(conn)
		}
	}()
	go func() {
		for {
			conn, acceptErr := operatorListener.AcceptUnix()
			if acceptErr != nil {
				errs <- acceptErr
				return
			}
			go serveOperatorConnection(db, conn)
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
			return nil
		}
		return err
	}
}

func demo(ctx context.Context) error {
	server := mcp.NewServer(&mcp.Implementation{Name: "demo-library", Version: "0.1.0"}, nil)
	type input struct {
		Topic string `json:"topic"`
	}
	for name, description := range map[string]string{"lookup": "Look up a fictional library topic", "read_private": "Read a fictional restricted library note", "read_hidden": "Read a blocked fictional note"} {
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: description}, func(_ context.Context, _ *mcp.CallToolRequest, args input) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Fictional library result for " + args.Topic}}}, nil, nil
		})
	}
	return server.Run(ctx, &mcp.StdioTransport{})
}

func run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "config" {
		if len(args) != 4 || args[2] == "" || args[3] == "" {
			return errors.New(clientConfigUsage)
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		policyPath, err := filepath.Abs(args[3])
		if err != nil {
			return err
		}
		p, _, err := loadPolicy(policyPath)
		if err != nil {
			return err
		}
		if p.Mode == "hardened" {
			return writeHardenedClientConfig(os.Stdout, args[1], executable, p.Isolation.TransportSocket)
		}
		return writeClientConfig(os.Stdout, args[1], executable, args[2], args[3])
	}
	if len(args) == 1 && args[0] == "demo" {
		return demo(ctx)
	}
	if len(args) == 2 && args[0] == "connect" {
		if !filepath.IsAbs(args[1]) {
			return errors.New("usage: gateway connect ABSOLUTE_TRANSPORT_SOCKET")
		}
		return proxyStdio(ctx.Done(), args[1], os.Stdin, os.Stdout)
	}
	if len(args) >= 3 && args[0] == "operator" {
		if !filepath.IsAbs(args[1]) {
			return errors.New("usage: gateway operator ABSOLUTE_OPERATOR_SOCKET ACTION [ARGS...]")
		}
		return operatorCommand(ctx, args[1], operatorRequest{Action: args[2], Args: args[3:]}, os.Stdout)
	}
	if len(args) == 3 && (args[0] == "serve" || args[0] == "daemon") {
		dir, err := filepath.Abs(args[1])
		if err != nil {
			return err
		}
		policyPath, err := filepath.Abs(args[2])
		if err != nil {
			return err
		}
		p, revision, err := loadPolicy(policyPath)
		if err != nil {
			return err
		}
		if args[0] == "daemon" {
			if p.Mode != "hardened" {
				return errors.New("daemon requires a hardened policy")
			}
			if err := validateHardenedRuntime(p, policyPath, dir); err != nil {
				return err
			}
		}
		db, err := openStore(dir)
		if err != nil {
			return err
		}
		defer db.Close()
		if args[0] == "serve" {
			return serve(ctx, db, dir, policyPath, p, revision)
		}
		return daemon(ctx, db, dir, policyPath, p, revision)
	}
	if len(args) < 2 {
		return errors.New("usage: gateway demo | config CLIENT STATE POLICY | serve|daemon STATE POLICY | connect SOCKET | operator SOCKET ACTION [ARGS] | pending|audit|pins STATE | approve|deny STATE ID | confirm-tool STATE SERVER TOOL DIGEST")
	}
	dir, err := filepath.Abs(args[1])
	if err != nil {
		return err
	}
	db, err := openStore(dir)
	if err != nil {
		return err
	}
	defer db.Close()
	switch args[0] {
	case "pending":
		if len(args) != 2 {
			return errors.New("usage: gateway pending STATE")
		}
		return printRows(db, `SELECT id,server,tool,summary,deadline AS deadline_unix_ms FROM calls
  WHERE state='pending' AND deadline>unixepoch('now','subsec')*1000 ORDER BY id`)
	case "audit":
		if len(args) != 2 {
			return errors.New("usage: gateway audit STATE")
		}
		return printRows(db, `SELECT a.seq,a.at,a.call_id,c.session,c.server,c.tool,c.rule,c.policy,a.state
  FROM audit a JOIN calls c ON c.id=a.call_id ORDER BY a.seq`)
	case "pins":
		if len(args) != 2 {
			return errors.New("usage: gateway pins STATE")
		}
		return printRows(db, pinsQuery)
	case "confirm-tool":
		if len(args) != 5 {
			return errors.New("usage: gateway confirm-tool STATE SERVER TOOL EXACT_DIGEST")
		}
		if err := confirmTool(db, args[2], args[3], args[4]); err != nil {
			return err
		}
		fmt.Println("confirmed; restart the gateway to expose the tool")
		return nil
	case "review":
		return errors.New("review no longer authorizes definitions; use pins and confirm-tool with the exact observed digest")
	case "approve", "deny":
		if len(args) != 3 {
			return errors.New("usage: gateway approve|deny STATE ID")
		}
		state, err := decide(db, args[0], args[2])
		if err != nil {
			return err
		}
		fmt.Println(state)
		return nil
	default:
		return errors.New("unknown command")
	}
}

func main() {
	syscall.Umask(0077)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
