<?php
/**
 * Plugin Name: Cowboy HTTPS Guard
 * Description: Built to work with Cowboy MCP. Adds outbound filtering to wp_http_request using an exact HTTPS endpoint and method allowlist.
 * Version: 1.0.1
 * Requires PHP: 8.0
 * Requires at least: 6.2
 * License: GPL-2.0-or-later
 * Update URI: https://github.com/bidrachav/cowboy-https-guard
 */
namespace CowboyHttpsGuard;
defined('ABSPATH') || exit;

// Cowboy MCP protects this namespace from option writes by the agent.
const RULES = 'cowboy_mcp_https_guard_rules_v1';
const LOG = 'cowboy_mcp_https_guard_events_v1';
const METHODS = ['GET','POST','PUT','PATCH','DELETE','HEAD'];
const COMPATIBLE = '1.7.12';

function ready(): bool {
    return defined('COWBOY_MCP_VERSION') && COWBOY_MCP_VERSION === COMPATIBLE
        && defined('COWBOY_MCP_PATH') && class_exists('Cowboy_MCP_Security')
        && !\Cowboy_MCP_Security::power_mode_enabled();
}

function valid_url($url): bool {
    if (!is_string($url) || strlen($url)>2048 ||
        !preg_match('#\Ahttps://([a-z0-9.-]+)(/[a-zA-Z0-9._~/-]*)\z#D', $url, $m)) return false;
    return filter_var($m[1], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
        && preg_match('/\.[a-z]{2,63}$/D', $m[1])
        && !preg_match('#\.(localhost|internal|local|home|lan)$#D', $m[1])
        && !str_contains($m[2], '//') && !preg_match('#/\.{1,2}(/|$)#', $m[2]);
}

function event(string $result, $method, $url): void {
    $events = (array)get_option(LOG, []);
    $host = valid_url($url) ? parse_url($url, PHP_URL_HOST) : '[invalid]';
    array_unshift($events, [gmdate('Y-m-d H:i:s'), $result, in_array($method,METHODS,true)?$method:'?', $host]);
    update_option(LOG, array_slice($events,0,30), false);
}

function request_issue($method, $args): string {
    $body = $args['body'] ?? null;
    if (in_array($method, ['GET','HEAD'], true) && !in_array($body, [null,'',[]], true)) {
        return 'Blocked query body';
    }
    $headers = $args['headers'] ?? [];
    if (!is_array($headers)) return 'Blocked headers';
    foreach ($headers as $key=>$value) {
        if (!in_array(strtolower((string)$key), ['accept','authorization','content-type','x-api-key'],true)
            || !is_string($value) || preg_match('/[\x00-\x1f\x7f]/', $value)) {
            return 'Blocked headers';
        }
    }
    return '';
}

function permitted($ok, $name, $args) {
    if (!$ok || $name !== 'wp_http_request') return $ok;
    $url = $args['url'] ?? '';
    $method = $args['method'] ?? 'GET';
    $reason = 'Denied';
    if (!ready()) $reason = 'Compatibility or Power Mode';
    elseif (valid_url($url) && in_array($method, METHODS, true)
        && in_array($method.' '.$url, (array)get_option(RULES,[]), true)) {
        $reason = request_issue($method,$args) ?: 'Allowed';
    }
    event($reason,$method,$url);
    return $reason === 'Allowed';
}
add_filter('cowboy_mcp_tool_allowed', __NAMESPACE__.'\permitted', PHP_INT_MAX, 3);

// Only the nearest WordPress HTTP wrapper counts. Nested requests by other
// plugins must never inherit the policy of an outer Cowboy call.
function direct_call(): bool {
    if (!defined('COWBOY_MCP_PATH')) return false;
    $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 16);
    foreach ($trace as $i=>$frame) {
        if (($frame['class']??'') !== 'WP_Http' || $frame['function'] !== 'request') continue;
        $caller = $trace[$i+1] ?? [];
        return !isset($caller['class'])
            && in_array($caller['function']??'', ['wp_safe_remote_request','wp_remote_request'], true)
            && wp_normalize_path($caller['file']??'') === wp_normalize_path(COWBOY_MCP_PATH.'includes/tools/core/diagnostics.php');
    }
    return false;
}

// Verify the effective destination again after WordPress argument processing.
function before_transport($pre, $args, $url) {
    if (!direct_call()) return $pre;
    $method = $args['method'] ?? '';
    if (!ready() || !valid_url($url) || !in_array($method, METHODS, true)
        || !in_array($method.' '.$url, (array)get_option(RULES,[]), true)
        || request_issue($method,$args) !== ''
        || ($args['sslverify']??null) !== true || empty($args['reject_unsafe_urls'])
        || !isset($args['redirection']) || $args['redirection'] !== 0 || $pre !== false) {
        event('Transport denied',$method,$url);
        return new \WP_Error('guard_denied','Cowboy HTTPS Guard refused the request.');
    }
    return false;
}
add_filter('pre_http_request', __NAMESPACE__.'\before_transport', PHP_INT_MAX, 3);

// WordPress applies this filter after pre_http_request. Restore its bundled CA.
function verify_tls($verify) {
    return direct_call() ? ABSPATH.WPINC.'/certificates/ca-bundle.crt' : $verify;
}
add_filter('https_ssl_verify', __NAMESPACE__.'\verify_tls', PHP_INT_MAX);

// Cowboy follows Location manually even when WordPress has redirection set to 0.
function response($response, $args, $url) {
    if (is_wp_error($response)) return $response;
    $code = (int)wp_remote_retrieve_response_code($response);
    if ($code>=300 && $code<400 && direct_call()) {
        event('Blocked redirect',$args['method']??'GET',$url);
        return new \WP_Error('guard_redirect','Cowboy HTTPS Guard refused a redirect. Use the final approved URL.');
    }
    return $response;
}
add_filter('http_response', __NAMESPACE__.'\response', PHP_INT_MAX, 3);
if (is_admin()) require __DIR__.'/admin.php';
