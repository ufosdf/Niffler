# Niffler
dig anywhere

# Configuration
## Cline
```json
{
  "mcpServers": {
    "Niffler MCP Server": {
      "disabled": false,
      "timeout": 60,
      "type": "stdio",
      "command": "python_path/python.exe",
      "args": [
        "server_path/Niffler/server.py"
      ],
      "env": {
        "FOFA_KEY": "",
        "VT_KEY": "",
        "HUNTER_KEY": "",
        "DAYDAYMAP_KEY": "",
        "CENSYS_KEY": "",
        "SECURITYTRAILS_KEY": "",
        "VIEWDNS_KEY":""
      }
    }
  }
}
```