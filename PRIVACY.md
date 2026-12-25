# Privacy

The local stdio server sends approved authentication and read requests to T-Bank's
services. Banking results become visible to the MCP client and its model provider.
There is no analytics service or remote tunnel in this fork.

Credentials are stored locally in `~/.local/share/tbank-mcp/session.json` (0600),
or the path specified by `TBANK_SESSION`. A CA bundle and process lock are also
stored locally. This fork does not record tool arguments or banking results to a
call trace. The login CLI obtains passwords/PINs/one-time codes in the terminal.

Remove the MCP entries from your clients to disconnect. Revoke the session through
the bank to invalidate access; deleting a local file does not revoke it.
