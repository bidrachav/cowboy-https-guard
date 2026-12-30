<?php
if (!defined('WP_CLI') || !WP_CLI || getenv('GITHUB_ACTIONS') !== 'true') exit;
wp_set_current_user(1);
$probe='https://guard.test/orders';
$result=Cowboy_MCP_Tools::call_tool(['name'=>'wp_http_request','arguments'=>['url'=>$probe,'method'=>'GET']]);
if (!str_contains(wp_json_encode($result),'requires PHP cURL')) {
    WP_CLI::error('Missing cURL did not fail closed: '.wp_json_encode($result));
}
WP_CLI::success('No Cowboy stream fallback without cURL.');
