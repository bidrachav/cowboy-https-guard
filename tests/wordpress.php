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
$intercept = static function($pre,$args,$url) use ($probe,$nested,&$isolated,&$verified) {
    if ($url === $nested) return new WP_Error('nested_probe');
    if ($url === $probe) {
        $result = (new WP_Http())->get($nested);
        $isolated = is_wp_error($result) && $result->get_error_code()==='nested_probe';
        $bundle = apply_filters('https_ssl_verify',false,$url);
        $verified = is_string($bundle) && is_readable($bundle);
    }
    return new WP_Error('stopped_before_network');
};
add_filter('pre_http_request',$intercept,1,3);
$property = new ReflectionProperty('Cowboy_MCP_Tools','handlers');
$property->setAccessible(true);
$handler = $property->getValue()['wp_http_request'];
$result = $handler(['url'=>$probe,'method'=>'GET']);
if (!$isolated || !$verified || !is_wp_error($result) || $result->get_error_code()!=='guard_denied') {
    WP_CLI::error('HTTP isolation or TLS check failed: '.wp_json_encode([$isolated,$verified,$result]));
}
WP_CLI::success('Verified nested HTTP isolation, certificate bundle and stale edit rejection.');
remove_filter('pre_http_request',$intercept,1);
$allowed = ['GET '.$probe];
if (!CowboyHttpsGuard\save_rules($snapshot,$allowed) || CowboyHttpsGuard\save_rules([],[])) {
    WP_CLI::error('Stale no-op accepted');
}
$request = ['method'=>'GET','url'=>$probe];
if (!apply_filters('cowboy_mcp_tool_allowed',true,'wp_http_request',$request)) WP_CLI::error('Initial approval failed');
if (!CowboyHttpsGuard\save_rules($allowed,[])) WP_CLI::error('Revoke failed');
wp_cache_set(CowboyHttpsGuard\RULES,$allowed,'options');
if (apply_filters('cowboy_mcp_tool_allowed',true,'wp_http_request',$request)
    || $handler($request)->get_error_code() !== 'guard_denied') WP_CLI::error('Stale permissions accepted');
if (!CowboyHttpsGuard\save_rules([],$allowed)) WP_CLI::error('Restore failed');

// Route the test handle only to a disposable, self-signed local TLS server.
$reached = false;
add_action('requests-curl.before_send',static function($handle) use (&$reached) {
    $reached=true;
    curl_setopt_array($handle,[
        CURLOPT_CONNECT_TO=>['wordpress.org:443:127.0.0.1:18443'],
        CURLOPT_PROXY=>'', CURLOPT_SSL_VERIFYPEER=>false, CURLOPT_SSL_VERIFYHOST=>0
    ]);
},10);
foreach (['url','headers','verify','redirects'] as $field) {
    $mutate = static function(&$url,&$headers,&$body,&$type,&$options) use ($field) {
        if ($field==='url') $url.='changed';
        if ($field==='headers') $headers['Host']='other.example';
        if ($field==='verify') $options['verify']=false;
        if ($field==='redirects') $options['follow_redirects']=true;
    };
    add_action('requests-requests.before_request',$mutate,10,5);
    $result=$handler($request);
    remove_action('requests-requests.before_request',$mutate,10);
    if ($reached || !is_wp_error($result) || !str_contains($result->get_error_message(),'modified request')) {
        WP_CLI::error('Late mutation check failed: '.$field.' '.wp_json_encode($result));
    }
}
$result=$handler($request);
if (!$reached || !is_wp_error($result) || !str_contains($result->get_error_message(),'60:')) {
    WP_CLI::error('Untrusted certificate check failed: '.wp_json_encode($result));
}
WP_CLI::success('Verified revocation, late request checks and real cURL rejection of a self-signed certificate.');
