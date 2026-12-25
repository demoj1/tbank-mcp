# Security boundary

This fork exposes an explicit allowlist of banking reads. Payment implementations,
shopping, booking, cancellation and messaging code are removed from the current tree.
They remain in upstream Git history; do not install an upstream release or an old commit.

`ReadOnlySession` checks the HTTP method, exact HTTPS host and path before dispatch,
including prepared requests. Redirects fail closed. Only two document paths accept
validated contact identifiers. Saved session data cannot add endpoint templates.

Exceptions: local authentication, token refresh, session keepalive, and POST-based
contact/promocode reads. This is not a network sandbox against someone who can edit
the code or execute arbitrary Python with the same credentials. The bank session
has ordinary bank permissions, not read-only scopes.

Login belongs in the user's terminal. Session files are written atomically with
mode 0600. The MCP wrapper serializes calls across processes sharing the same session
file. Never copy passwords, PINs, OTPs, cookies or tokens into Git or agent chats.

TLS uses system trust plus the pinned public root in `tbank_mcp/ca/roots`.
Network responses are never used to learn a trust root. Review upstream merges,
dependencies and every addition to `endpoints.py` as security-sensitive changes.
