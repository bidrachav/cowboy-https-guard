<?php
// CLI only. No real network or WordPress database access.
if (PHP_SAPI!=='cli' && PHP_SAPI!=='wasm' && !defined('GUARD_TEST')) exit;
define('ABSPATH',__DIR__);
define('WPINC','/wp-includes');
$wpdb = new class {
    public $options='wp_options';
    public $last_error='';
    function get_var($q){return isset($GLOBALS['db'][$q[1]]) ? serialize($GLOBALS['db'][$q[1]]) : null;}
    function prepare(...$args){return $args;}
    function query($q){
        global $db;
        if (str_starts_with($q[0],'INSERT')) {
            if (isset($db[$q[1]])) return 0;
            $db[$q[1]]=unserialize($q[2]);
        } else {
            if (serialize($db[$q[2]]??null)!==$q[3]) return 0;
            $db[$q[2]]=unserialize($q[1]);
        }
        return 1;
    }
};
function wp_cache_delete(...$args){}
define('COWBOY_MCP_VERSION',getenv('COWBOY_VERSION') ?: '1.7.12');
define('COWBOY_MCP_PATH',realpath(getenv('COWBOY_SRC') ?: 'src/cowboy-mcp').'/');
class Cowboy_MCP_Tools {static function tool(...$args){return $args;}}
class Cowboy_MCP_Security {
    static function power_mode_enabled(){return !empty($GLOBALS['power']);}
    static function validate_url_ssrf($url){return true;}
}
class WP_Error {function __construct(public $code, public $message){}}
function is_wp_error($r){return $r instanceof WP_Error;}
function is_admin(){return true;}
function add_action(...$args){}
function add_filter($name,$fn,...$args){$GLOBALS['hooks'][$name]=$fn;}
function get_option($k,$default=[]){return $GLOBALS['db'][$k]??$default;}
function update_option($k,$v,...$args){$GLOBALS['db'][$k]=$v;return true;}
function delete_option($k){unset($GLOBALS['db'][$k]);}
function wp_normalize_path($p){return str_replace('\\','/',$p);}
function esc_url_raw($s){return $s;}
function wp_remote_retrieve_response_code($r){return $r['code'];}
function wp_remote_retrieve_header($r,$key){return $r[$key]??'';}
function wp_remote_retrieve_headers($r){return [];}
function wp_remote_retrieve_body($r){return 'ok';}
function wp_safe_remote_request($url,$args){
    $args['reject_unsafe_urls']=true;
    return (new WP_Http)->request($url,$args);
}
class WP_Http {
  function get($url){return $this->request($url,[]);}
  function request($url,$args){
    global $hooks,$sent,$status,$mutation,$tls,$nested;
    if ($url==='https://api.example.com/orders') {
        $args=array_replace($args,$mutation??[]);
        if ($nested===true) $nested=$this->get('https://other.example/');
    }
    $pre=$hooks['pre_http_request'](false,$args,$url);
    if($pre!==false)return $pre;
    $tls[$url]=$hooks['https_ssl_verify'](false);
    $sent++;
    return $hooks['http_response'](['code'=>$status,'location'=>'https://other.example/path'],$args,$url);
  }
}
function current_user_can($s){return true;}
function check_admin_referer($s){}
function wp_nonce_field($s){}
function wp_unslash($a){return $a;}
function esc_html($s){return htmlspecialchars($s);}
function esc_attr($s){return htmlspecialchars($s);}
function check($ok,$name){if(!$ok)throw new Exception($name);echo "PASS $name\n";}
function submit($input){
    $_SERVER['REQUEST_METHOD']='POST';
    $_POST=$input;
    ob_start();
    CowboyHttpsGuard\page();
    return ob_get_clean();
}
require dirname(__DIR__).'/cowboy-https-guard.php';
$def=require COWBOY_MCP_PATH.'includes/tools/core/diagnostics.php';
$handler=$def['handlers']['wp_http_request'];
$gate=$hooks['cowboy_mcp_tool_allowed'];
$url='https://api.example.com/orders';
$args=['method'=>'POST','url'=>$url];
$ok=fn($a)=>$gate(true,'wp_http_request',$a);
check(!$ok($args),'empty list');
$html=submit(['guard_op'=>'add','method'=>'POST','endpoint'=>$url]);
check(str_contains($html,$url)&&$ok($args),'add and allow');
check(!$gate(false,'wp_http_request',$args),'preserve previous denial');
check($gate(true,'wp_list_posts',[]),'other tool unchanged');
check(!$ok(['url'=>$url]),'wrong method');
foreach(['http://api.example.com/orders',$url.'/',$url.'?x=1',$url.'#f','https://api.example.com.evil.org/orders','https://api.example.com@evil.org/orders','https://127.0.0.1/a','https://a.example.com:9000/x','https://api.example.com/../orders'] as $bad)
    check(!$ok(['url'=>$bad,'method'=>'POST']),'deny '.$bad);
check(!$ok($args+['headers'=>['Host'=>'evil.org']]),'host header');
$power=true;check(!$ok($args),'Power Mode');$power=false;
$sent=0;$status=200;
check($handler($args)['status_code']===200&&$sent===1,'Cowboy transport');
check(is_wp_error($handler(['url'=>'https://other.example/']))&&$sent===1,'transport recheck');
$status=302;
check(is_wp_error($handler($args))&&$sent===2,'redirect blocked before follow');
check(wp_safe_remote_request('https://other.example/',[])['code']===302,'other plugin redirect unaffected');
check($tls[$url]===ABSPATH.WPINC.'/certificates/ca-bundle.crt','TLS verification restored');
$nested=true;
$handler($args);
check(is_array($nested)&&$nested['code']===302&&$tls['https://other.example/']===false,'nested WP_Http isolation');
foreach (['Host'=>'other.example','Accept'=>"a\nb"] as $k=>$v) {
    $mutation=['headers'=>[$k=>$v]];
    check($handler($args)->code==='guard_denied','processed header '.$k);
}
$mutation=['cookies'=>['session'=>'unexpected']];
check($handler($args)->code==='guard_denied','processed cookies denied');
$mutation=[];
$wpdb->last_error='unavailable';
check(!$ok($args)&&$handler($args)->code==='guard_denied','database unavailable');
$wpdb->last_error='';
foreach (['GET','HEAD'] as $method) {
    submit(['guard_op'=>'add','method'=>$method,'endpoint'=>$url]);
    $read=['method'=>$method,'url'=>$url];
    check($ok($read)&&!$ok($read+['body'=>['x'=>'1']]),$method.' body rejected');
    $mutation=['body'=>['x'=>'1']];
    check($handler($read)->code==='guard_denied',$method.' processed body rejected');
    $mutation=[];
}
$old=get_option(CowboyHttpsGuard\RULES);
check(!CowboyHttpsGuard\save_rules([],[]),'stale no-op rejected');
submit(['guard_op'=>'remove','rule'=>'POST '.$url]);
check(!CowboyHttpsGuard\save_rules($old,array_merge($old,['POST https://other.example/'])),'stale edit rejected');
check(!$ok($args),'remove');
submit(['guard_op'=>'clear']);
check(!get_option(CowboyHttpsGuard\LOG),'clear history');
