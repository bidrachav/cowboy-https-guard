<?php
// Run only inside the disposable WordPress instance created by Actions.
if (!defined('WP_CLI') || !WP_CLI || getenv('GITHUB_ACTIONS') !== 'true') exit;
if (COWBOY_MCP_VERSION !== getenv('COWBOY_VERSION')) WP_CLI::error('Unexpected upstream version');
if (!CowboyHttpsGuard\ready()) WP_CLI::error('Guard not ready');
wp_set_current_user(1);
$url = 'https://api.example.com/orders';
$args = ['method'=>'POST','url'=>$url];
update_option(CowboyHttpsGuard\RULES, ['POST '.$url], false);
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
