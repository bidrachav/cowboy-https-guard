<?php
// Run only inside the disposable WordPress instance created by Actions.
if (!defined('WP_CLI') || !WP_CLI || getenv('GITHUB_ACTIONS') !== 'true') exit;
if (COWBOY_MCP_VERSION !== getenv('COWBOY_VERSION')) WP_CLI::error('Unexpected upstream version');
if (!CowboyHttpsGuard\ready()) WP_CLI::error('Guard not ready');
wp_set_current_user(1);
$url = 'https://api.example.com/orders';
$args = ['method'=>'POST','url'=>$url];
require_once WP_PLUGIN_DIR.'/cowboy-https-guard/admin.php';
$snapshot = ['POST '.$url];
if (!CowboyHttpsGuard\save_rules([], $snapshot)
    || !CowboyHttpsGuard\save_rules($snapshot, [])
    || CowboyHttpsGuard\save_rules($snapshot, ['POST '.$url,'GET '.$url])
    || get_option(CowboyHttpsGuard\RULES) !== []
    || !CowboyHttpsGuard\save_rules([], $snapshot)) WP_CLI::error('Concurrent rule protection failed');
if (!apply_filters('cowboy_mcp_tool_allowed',true,'wp_http_request',$args)) WP_CLI::error('Approved endpoint rejected');
if (!Cowboy_MCP_Security::is_protected_option(CowboyHttpsGuard\RULES)) WP_CLI::error('Rules option no longer protected');
$args['url'] .= '/unapproved';
foreach ([
    ['name'=>'wp_http_request','arguments'=>$args],
    ['name'=>'cowboy_run','arguments'=>['tool'=>'wp_http_request','arguments'=>$args]]
] as $request) {
    $result = Cowboy_MCP_Tools::call_tool($request);
    if (!is_wp_error($result) || $result->get_error_code() !== 'tool_blocked') {
        WP_CLI::error('Dispatcher denial failed for '.$request['name']);
    }
}
WP_CLI::success('WordPress loaded both plugins and Cowboy enforced direct and nested denials.');

// Stop at pre_http_request, before any transport. Exercise the real wrapper stack.
$probe = 'https://wordpress.org/';
$nested = 'https://example.org/';
$isolated = false;
$verified = false;
add_filter('pre_http_request', static function($pre,$args,$url) use ($probe,$nested,&$isolated,&$verified) {
    if ($url === $nested) return new WP_Error('nested_probe');
    if ($url === $probe) {
        $result = (new WP_Http())->get($nested);
        $isolated = is_wp_error($result) && $result->get_error_code()==='nested_probe';
        $bundle = apply_filters('https_ssl_verify',false,$url);
        $verified = is_string($bundle) && is_readable($bundle);
    }
    return new WP_Error('stopped_before_network');
}, 1, 3);
$property = new ReflectionProperty('Cowboy_MCP_Tools','handlers');
$property->setAccessible(true);
$handler = $property->getValue()['wp_http_request'];
$result = $handler(['url'=>$probe,'method'=>'GET']);
if (!$isolated || !$verified || !is_wp_error($result) || $result->get_error_code()!=='guard_denied') {
    WP_CLI::error('HTTP isolation or TLS check failed: '.wp_json_encode([$isolated,$verified,$result]));
}
WP_CLI::success('Verified nested HTTP isolation, certificate bundle and stale edit rejection.');
