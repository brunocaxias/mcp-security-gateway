package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestClientConfig(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, `gateway "local"`)
	state := filepath.Join(dir, "client state")
	policy := filepath.Join(dir, "política.json")
	for _, target := range []string{"codex", "claude-code", "claude-desktop"} {
		t.Run(target, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeClientConfig(&out, target, executable, state, policy); err != nil {
				t.Fatal(err)
			}
			args := []string{"serve", state, policy}
			if target == "codex" {
				commandJSON, _ := json.Marshal(executable)
				argsJSON, _ := json.Marshal(args)
				for _, line := range []string{"[mcp_servers.security_gateway]", "command = " + string(commandJSON), "args = " + string(argsJSON), "tool_timeout_sec = 90"} {
					if !strings.Contains(out.String(), line+"\n") {
						t.Fatalf("missing config line %q", line)
					}
				}
				return
			}
			var config struct {
				Servers map[string]struct {
					Command string
					Args    []string
					Type    string
					Timeout int
				} `json:"mcpServers"`
			}
			if err := json.Unmarshal(out.Bytes(), &config); err != nil {
				t.Fatal(err)
			}
			server := config.Servers["security_gateway"]
			if server.Command != executable || !slices.Equal(server.Args, args) {
				t.Fatalf("invalid command: %+v", server)
			}
			if target == "claude-code" && (server.Type != "stdio" || server.Timeout != 90_000) {
				t.Fatalf("invalid Claude Code entry: %+v", server)
			}
			if target == "claude-desktop" && (server.Type != "" || server.Timeout != 0) {
				t.Fatalf("unexpected Claude Desktop fields: %+v", server)
			}
		})
	}
}

func TestHardenedClientConfigUsesStdioConnector(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "gateway")
	socket := filepath.Join(dir, "agent.sock")
	for _, target := range []string{"codex", "claude-code", "claude-desktop"} {
		t.Run(target, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeHardenedClientConfig(&out, target, executable, socket); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "connect") || !strings.Contains(out.String(), socket) {
				t.Fatalf("hardened config did not use stdio connector: %s", out.String())
			}
			if target == "claude-code" && !strings.Contains(out.String(), `"type": "stdio"`) {
				t.Fatalf("Claude Code config did not declare stdio: %s", out.String())
			}
		})
	}
}
