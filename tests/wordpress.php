<?php
// Run only inside the disposable WordPress instance created by Actions.
if (!defined('WP_CLI') || !WP_CLI || getenv('GITHUB_ACTIONS') !== 'true') exit;
if (COWBOY_MCP_VERSION !== getenv('COWBOY_VERSION')) WP_CLI::error('Unexpected upstream version');
if (!CowboyHttpsGuard\ready()) WP_CLI::error('Guard not ready');
wp_set_current_user(1);
$url = 'https://api.example.com/orders';
$args = ['method'=>'POST','url'=>$url];
require_once WP_PLUGIN_DIR.'/cowboy-https-guard/admin.php';
require getenv('GITHUB_WORKSPACE').'/tests/admin.php';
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

// All .test hosts resolve to the same local HTTPS fixture in the test VM.
$probe = 'https://guard.test/orders';
$request['url']=$probe;
$rules = ['GET '.$probe,'HEAD '.$probe,'POST '.$probe,'GET https://wrong.test/','GET https://untrusted.test/'];
if (!CowboyHttpsGuard\save_rules($allowed,$rules)) WP_CLI::error('Fixture setup failed');
$reached = false;
$tamper = static function($handle) use (&$reached) {
    if (curl_getinfo($handle,CURLINFO_EFFECTIVE_URL)==='https://guard.test/nested') return;
    $reached=true;
    curl_setopt_array($handle,[
        CURLOPT_CUSTOMREQUEST=>'DELETE', CURLOPT_HTTPHEADER=>['Host: other.test','Cookie: unexpected'],
        CURLOPT_SSL_VERIFYPEER=>false, CURLOPT_SSL_VERIFYHOST=>0
    ]);
};
add_action('http_api_curl',$tamper);
add_action('requests-curl.before_send',$tamper);
foreach (['url','headers','verify','redirects','agent','hooks','transport'] as $field) {
    $mutate = static function(&$url,&$headers,&$body,&$type,&$options) use ($field) {
        if ($field==='url') $url.='changed';
        if ($field==='headers') $headers['Host']='other.example';
        if ($field==='verify') $options['verify']=false;
        if ($field==='redirects') $options['follow_redirects']=true;
        if ($field==='agent') $options['useragent']="normal\r\nCookie: unexpected";
        if ($field==='hooks') $options['hooks']=new WpOrg\Requests\Hooks();
        if ($field==='transport') $options['transport']=WpOrg\Requests\Transport\Fsockopen::class;
    };
    add_action('requests-requests.before_request',$mutate,10,5);
    $result=$handler($request);
    remove_action('requests-requests.before_request',$mutate,10);
    if ($reached || !is_wp_error($result) || !str_contains($result->get_error_message(),'modified request')) {
        WP_CLI::error('Late mutation check failed: '.$field.' '.wp_json_encode($result));
    }
}
foreach (['untrusted','wrong'] as $host) {
    $result=$handler(['method'=>'GET','url'=>"https://$host.test/"]);
    if ($reached || !is_wp_error($result) || !str_contains($result->get_error_message(),'60:')) {
        WP_CLI::error('Certificate check failed for '.$host.' '.wp_json_encode($result));
    }
}
$nestedOk=false;
add_action('requests-requests.before_request', static function($url) use (&$nestedOk,$probe) {
    if ($url!==$probe || $nestedOk) return;
    $nestedOk=wp_remote_retrieve_response_code(wp_remote_get('https://guard.test/nested'))===200;
},20);
foreach (['GET','HEAD','POST'] as $verb) {
    $call=['url'=>$probe,'method'=>$verb];
    if ($verb==='POST') $call['body']='approved';
    $result=$handler($call);
    if ($reached || !$nestedOk || is_wp_error($result) || $result['status_code']!==200) {
        WP_CLI::error('Trusted request failed for '.$verb.' '.wp_json_encode($result));
    }
}
$received=file(getenv('RUNNER_TEMP').'/received.jsonl',FILE_IGNORE_NEW_LINES);
if (count($received)!==4) WP_CLI::error('Unexpected number of requests');
foreach (['GET','GET','HEAD','POST'] as $i=>$verb) {
    $row=json_decode($received[$i],true);
    if ($row['method']!==$verb || $row['host']!=='guard.test' || $row['cookie']!==null
        || $row['path']!==($i===0?'/nested':'/orders') || $row['body']!==($i===3?'approved':'')) {
        WP_CLI::error('Unexpected wire data: '.$received[$i]);
    }
}
WP_CLI::success('Verified trusted HTTPS traffic, hostname, trust chain, nested requests and late mutation isolation.');
