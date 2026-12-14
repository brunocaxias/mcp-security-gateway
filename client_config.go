package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
)

const clientConfigUsage = "usage: gateway config codex|claude-code|claude-desktop STATE POLICY"

func writeClientConfig(out io.Writer, client, executable, state, policy string) error {
	if !filepath.IsAbs(executable) {
		return errors.New("gateway executable path must be absolute")
	}
	state, err := filepath.Abs(state)
	if err != nil {
		return err
	}
	policy, err = filepath.Abs(policy)
	if err != nil {
		return err
	}
	args := []string{"serve", state, policy}
	switch client {
	case "codex":
		// JSON string and array escapes are compatible with TOML for valid Unix path characters.
		command, _ := json.Marshal(executable)
		arguments, _ := json.Marshal(args)
		_, err := fmt.Fprintf(out, "[mcp_servers.security_gateway]\ncommand = %s\nargs = %s\ntool_timeout_sec = 90\n", command, arguments)
		return err
	case "claude-code", "claude-desktop":
		server := map[string]any{"command": executable, "args": args}
		if client == "claude-code" {
			server["type"] = "stdio"
			server["timeout"] = 90000
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(map[string]any{"mcpServers": map[string]any{"security_gateway": server}})
	default:
		return errors.New(clientConfigUsage)
	}
}
