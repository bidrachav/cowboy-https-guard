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

[Cowboy MCP compatibility](https://github.com/bidrachav/cowboy-https-guard/actions/workflows/compatibility.yml) checks WordPress.org each Monday at 12:23 UTC and tests pushes to main. Run the workflow manually for a nonpublishing rehearsal. The matrix includes the pinned version and newer stable versions listed through the latest release. Only a scheduled run or its rerun can publish.

The test matrix installs both plugins on disposable sites using the minimum and latest WordPress/PHP pairs. It exercises administrative permissions, option protection, direct and nested tool denials, TLS and request isolation. New candidates always run fresh tests.

## Automated compatibility releases

If several stable Cowboy versions appeared that week, the workflow tests them all and targets the latest for a single release. The build increments Guard's patch number, updates the exact Cowboy pin and prepares a full review snapshot against the isolated review/security-base branch. Never merge these review PRs.

The GitHub-hosted Copilot job uses the [review API](https://docs.github.com/en/rest/pulls/copilot-code-review). Set the environment secret `COPILOT_REVIEW_TOKEN` in the main-only `guard-review` environment to a fine-grained token from a Copilot-licensed maintainer. Limit it to this repository and Pull requests (read and write). Renew it before expiration. No checkout runs in this job. Only the reviewer request uses the token. A missing or ineligible token blocks new automated reviews. Run compatibility.yml manually on main to test without publishing.

The gate checks the review commit, Copilot bot identity, successful check, explicit clean verdict, file coverage and absence of review comments. Missing or ambiguous reviews, findings, upstream incompatibilities and changed source block publication. Inspect the Actions run and review PR before fixing issues on main. A changed candidate requires a new review. Published releases include a verified installable ZIP. WordPress installation remains manual. GitHub may disable schedules after 60 days without repository activity.

The release job updates main and the version tag together. If uploading the ZIP fails afterwards, rerun failed jobs on the original scheduled run. It will verify the same commit and tag before resuming. Manual dispatch is a rehearsal only.

Set the COWBOY_SRC environment variable to an extracted Cowboy MCP 1.7.12 directory and run `php tests/check.php` from this repository. The tests load Cowboy's diagnostics handler with simulated WordPress functions and transport. They do not contact external endpoints or replace live compatibility testing.

License: [GPL-2.0-or-later](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html).
