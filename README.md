# Cowboy HTTPS Guard

A standalone WordPress companion built to work with [Cowboy MCP](https://wordpress.org/plugins/cowboy-mcp/). It adds outbound filtering to the `wp_http_request` tool. Administrators approve an exact HTTPS URL and method. The agent can choose among approved pairs. Everything else through this tool is denied by default.

Independent project. No Cowboy files are changed. No external account, telemetry or GitHub connection is needed to run the guard.

## Install

1. Use WordPress 6.2+, PHP 8.0+ and Cowboy MCP **1.7.12** with Power Mode off. Start on staging. Keep the HTTP tool disabled in your connection during setup.
2. Download **cowboy-https-guard.zip** from [Releases](https://github.com/bidrachav/cowboy-https-guard/releases/latest). In Plugins → Add Plugin → Upload Plugin, upload it and activate.
3. Open **Settings → Cowboy HTTPS Guard**. Add one rule per operation, for example `POST https://api.example.com/orders`. Replace the example with your endpoint. Use a lowercase public domain and include a path (`/` for the root). Case and trailing slashes matter.
4. In Cowboy MCP → Connections → Edit access → Custom, grant only the tools needed, including HTTP Request. Verify a harmless approved request and a denied request to a different path on a test service you control. Check Recent decisions and the receiving server. Confirm your other plugins still work.
5. Remove a rule to revoke it. Disable the HTTP tool in Cowboy **before** deactivating this guard. Deactivation removes enforcement. Settings and history remain in the WordPress database for reactivation.

## Boundaries

- HTTPS on the default port only. No query strings, fragments, wildcard hosts, credentials in URLs, explicit ports, percent escapes or redirects. Supply data in a POST body when appropriate. Supported headers are Accept, Authorization, Content-Type and X-API-Key. Cowboy's own URL safety checks still apply.
- The agent controls request data sent to approved destinations. Approve only trusted endpoints that do not forward arbitrary traffic. Use narrowly scoped API credentials. Avoid secret URLs. Approved paths are stored in WordPress and visible to administrators.
- The guard uses Cowboy's tool permission filter, then checks the direct diagnostics HTTP caller in WordPress HTTP hooks. Other plugins' HTTP requests are left alone. This depends on Cowboy's file layout and hooks. It assumes trusted WordPress code and administrators. It is not a network firewall.
- Email, remote media imports, other tools, AI client traffic and third-party plugins are outside this policy. Restrict these separately. Do not grant agents plugin management, arbitrary code execution, database or settings changes that could defeat the guard.
- The latest 30 local events contain UTC time, method, host and decision. No request bodies, authorization headers or URL paths are logged by this plugin. Cowboy and your host may keep separate logs. History is for troubleshooting and may miss concurrent events.
- No automatic updates. Before changing Cowboy versions, disable HTTP Request and check for a compatible release. The guard denies unrecognized versions while Cowboy invokes its permission hook. If an update removes the hook, enforcement cannot be guaranteed. Upload a replacement ZIP to update. Recheck on staging after changes to WordPress or Cowboy.

## Testing

Version 1.0.2 requires PHP cURL with TLS support for Cowboy HTTP requests. It checks rules directly in the database and uses an isolated cURL transport after WordPress request validation. Stream fallback, WordPress HTTP proxies and file streaming are refused for this tool. Site-wide cURL hooks, including any that implement policy, will not see this tool's handle. Keep network restrictions at the hosting layer if required. Other plugins keep their own HTTP behavior.

Version 1.0.1 hardens rule updates against concurrent edits and checks headers again after WordPress request filters. GET and HEAD must have no body. Direct Cowboy requests enforce certificate validation with WordPress's bundled CA certificates. Update via the release ZIP to retain existing rules.

[Cowboy MCP compatibility](https://github.com/bidrachav/cowboy-https-guard/actions/workflows/compatibility.yml) checks WordPress.org every six hours and on pushes to main. Run workflow manually to force a fresh test. The matrix includes the pinned version and newer stable versions listed through the latest release. Scheduled runs reuse successful results by version and commit until cache eviction. Failures are retried at the next check.

Actions installs both plugins in a disposable WordPress site, verifies option protection and direct and nested tool denials, and runs the simulated transport suite. For unapproved versions only the temporary Guard copy gets a changed pin. Passing tests do not authorize a new version, update your site or publish a release. Check the Actions tab for failures and candidate results. GitHub can pause public repository schedules after 60 days of inactivity.

Set the COWBOY_SRC environment variable to an extracted Cowboy MCP 1.7.12 directory and run `php tests/check.php` from this repository. The tests load Cowboy's diagnostics handler with simulated WordPress functions and transport. They do not contact external endpoints or replace live compatibility testing.

License: [GPL-2.0-or-later](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html).
