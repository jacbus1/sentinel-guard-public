/** Agent Guard help text, kept apart so the translations can import it. */
export const help = `Agent Guard
  agent install claude-code [--project <dir> | --user] [--mode enforce|advise]
                                        Add Sentinel hooks to Claude Code (every tool call, tool
                                        output and prompt is checked by the gateway)
  agent install cursor [--project <dir> | --user]
                                        Add Sentinel hooks to Cursor (shell, MCP, file reads, prompts)
  agent uninstall claude-code|cursor [--project <dir> | --user]
  agent wrap-mcp <mcp.json> [--server <name>]... [--dry-run]
                                        Route the MCP servers in a config file through Sentinel
                                        (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code)
  agent unwrap-mcp <mcp.json>           Undo wrap-mcp
  agent mcp-proxy --name <server> -- <command> [args...]
                                        Run an MCP server behind Sentinel (wrap-mcp writes this)
  agent check [file]                    Look for prompt injection and personal data in a file or stdin
  agent status                          Show Agent Guard settings
`;
