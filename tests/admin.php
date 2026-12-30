<?php
// Exercise the actual admin page, capability checks, database and WP nonces.
if (!defined('WP_CLI') || !WP_CLI || getenv('GITHUB_ACTIONS') !== 'true') exit;

(static function () {
    $subscriber = wp_insert_user(['user_login'=>'viewer','role'=>'subscriber','user_pass'=>wp_generate_password()]);
    if (is_wp_error($subscriber)) WP_CLI::error('Cannot create test subscriber');
    $old = [$_POST,$_REQUEST,$_SERVER['REQUEST_METHOD']??'GET'];
    $stop = static fn()=>static function(){ throw new RuntimeException('guard test wp_die'); };
    add_filter('wp_die_handler',$stop,PHP_INT_MAX);
    $_SERVER['REQUEST_METHOD']='POST';
    $endpoint='https://api.example.com/test';
    $rule='POST '.$endpoint;
    $history=[['2026-01-01','Allowed','POST','api.example.com']];
    foreach (['add','clear','remove'] as $op) {
        update_option(CowboyHttpsGuard\LOG,$history,false);
        $before=$op==='add'?[]:[$rule];
        foreach (['subscriber','missing','invalid','valid'] as $case) {
            wp_set_current_user($case==='subscriber'?$subscriber:1);
            $_POST=['guard_op'=>$op,'endpoint'=>$endpoint,'method'=>'POST','rule'=>$rule];
            if ($case!=='missing') $_POST['_wpnonce']=$case==='invalid'?'bad':wp_create_nonce('chguard_save');
            $_REQUEST=$_POST;
            $denied=false;
            ob_start();
            try {
                CowboyHttpsGuard\page();
            } catch (RuntimeException $e) {
                if ($e->getMessage()!=='guard test wp_die') throw $e;
                $denied=true;
            } finally {
                ob_end_clean();
            }
            $success=$case==='valid';
            $expected=$success?($op==='remove'?[]:[$rule]):$before;
            if ($denied===$success || CowboyHttpsGuard\stored_rules()!==$expected
                || get_option(CowboyHttpsGuard\LOG,[])!==($success && $op==='clear'?[]:$history)) {
                WP_CLI::error("Unexpected admin write result for $op / $case");
            }
        }
    }
    remove_filter('wp_die_handler',$stop,PHP_INT_MAX);
    [$_POST,$_REQUEST,$_SERVER['REQUEST_METHOD']]=$old;
    delete_option(CowboyHttpsGuard\LOG);
    delete_option(CowboyHttpsGuard\RULES);
    WP_CLI::success('All 12 admin permission, nonce and write checks passed.');
})();
