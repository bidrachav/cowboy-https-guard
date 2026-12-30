<?php
namespace CowboyHttpsGuard;
defined('ABSPATH') || exit;

add_action('admin_menu', static function(){
    add_options_page('Cowboy HTTPS Guard','Cowboy HTTPS Guard','manage_options','cowboy-https-guard',__NAMESPACE__.'\page');
});
add_action('admin_notices', static function(){
    if (current_user_can('manage_options') && defined('COWBOY_MCP_VERSION') && !ready()) {
        echo '<div class="notice notice-error"><p><strong>Cowboy HTTPS Guard</strong> requires Cowboy MCP 1.7.12 with Power Mode off. Disable wp_http_request in your connection until compatibility is verified.</p></div>';
    }
});
// Match the exact serialized snapshot so a stale writer cannot undo a revocation.
function save_rules(array $before, array $after): bool {
    global $wpdb;
    if ($before === $after) return stored_rules() === $before;
    $changed = $wpdb->query($wpdb->prepare(
        "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND BINARY option_value = %s",
        serialize($after), RULES, serialize($before)
    ));
    if ($changed === 0 && !$before) {
        $changed = $wpdb->query($wpdb->prepare(
            "INSERT IGNORE INTO {$wpdb->options} (option_name,option_value,autoload) VALUES (%s,%s,'no')",
            RULES, serialize($after)
        ));
    }
    wp_cache_delete(RULES,'options');
    wp_cache_delete('notoptions','options');
    wp_cache_delete('alloptions','options');
    return $changed === 1;
}
function page() {
    if (!current_user_can('manage_options')) wp_die('Administrator permission required.');
    $rules = stored_rules();
    if ($rules === null) wp_die('Cannot read HTTPS Guard rules. Check database access.');
    $before = $rules;
    $message = '';
    $error = false;
    if ($_SERVER['REQUEST_METHOD']==='POST') {
        check_admin_referer('chguard_save');
        $input = wp_unslash($_POST);
        $op = $input['guard_op']??'';
        $method = $input['method']??'';
        $url = is_string($input['endpoint']??null) ? trim($input['endpoint']) : '';
        if ($op==='clear') {
            delete_option(LOG);
            $message='History cleared.';
        } elseif ($op==='add' && valid_url($url) && in_array($method,METHODS,true)) {
            $rules[]=$method.' '.$url;
            $rules=array_values(array_unique($rules));
            sort($rules);
            $message='Endpoint approved.';
        } elseif ($op==='remove' && is_string($input['rule']??null)) {
            $rules=array_values(array_diff($rules,[$input['rule']]));
            $message='Rule removed.';
        } else {
            $error=true;
            $message='Enter an exact HTTPS URL with a lowercase hostname and a path. See the format below.';
        }
        if (!$error && $op!=='clear') {
            if (!save_rules($before,$rules)) {
                $error=true;
                $message='Could not save. Another administrator may have changed the rules. Check the current list and retry.';
                $rules=stored_rules() ?? [];
            }
        }
    }
    ?>
    <div class="wrap" style="max-width:1000px">
    <h1>Cowboy HTTPS Guard</h1>
    <p>Outbound filtering for Cowboy MCP &middot; <code>wp_http_request</code> only</p>
    <?php if ($message): ?><div class="notice notice-<?= $error?'error':'success' ?> inline"><p><?= esc_html($message) ?></p></div><?php endif; ?>
    <div class="notice notice-<?= ready()?'success':'warning' ?> inline"><p><strong>
    <?= ready()?'Default deny &middot; Only listed method and URL pairs are permitted.':'Not ready &middot; Requires Cowboy MCP 1.7.12 with Power Mode off.' ?>
    </strong></p></div>
    <div class="card" style="max-width:none;padding:12px 20px 20px">
    <h2>Approve an endpoint</h2>
    <form method="post">
    <?php wp_nonce_field('chguard_save'); ?>
    <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:end">
    <label>Method<br><select name="method"><?php foreach(METHODS as $m) echo '<option>'.esc_html($m).'</option>'; ?></select></label>
    <label style="flex:1;min-width:200px">Exact HTTPS URL<br><input style="width:100%" required type="url" maxlength="2048" name="endpoint" placeholder="https://api.example.com/orders"></label>
    <button class="button button-primary" name="guard_op" value="add">Add rule</button></div>
    <p class="description" style="margin-top:12px">Use a lowercase domain and a literal path, including / for the root. Paths are case-sensitive. No wildcards, query strings, encoded characters, fragments, explicit ports or redirects.</p>
    </form></div>
    <h2>Approved endpoints (<?= count($rules) ?>)</h2>
    <table class="widefat striped"><thead><tr><th>Method</th><th>Destination</th><th>Access</th></tr></thead><tbody>
    <?php if (!$rules) echo '<tr><td colspan="3">No rules. All requests through this tool are denied.</td></tr>';
    foreach($rules as $rule): [$m,$u]=explode(' ',$rule,2); ?>
    <tr><td><code><?= esc_html($m) ?></code></td><td style="overflow-wrap:anywhere"><?= esc_html($u) ?></td>
    <td><form method="post"><?php wp_nonce_field('chguard_save'); ?>
    <input type="hidden" name="rule" value="<?= esc_attr($rule) ?>"><button name="guard_op" value="remove" class="button-link-delete">Remove</button></form></td></tr>
    <?php endforeach; ?></tbody></table>
    <p>Approved endpoints can receive agent-supplied data. Restrict other tools separately in Cowboy MCP &rarr; Connections &rarr; Edit access &rarr; Custom.</p>
    <h2>Recent decisions</h2>
    <p>Last 30 events on this site. Allowed means the rule matched, not that delivery succeeded.</p>
    <table class="widefat striped"><thead><tr><th>Time (UTC)</th><th>Decision</th><th>Method</th><th>Host</th></tr></thead><tbody>
    <?php $events=(array)get_option(LOG,[]);
    if (!$events) echo '<tr><td colspan="4">No decisions recorded yet.</td></tr>';
    foreach($events as $row) {
        echo '<tr>';
        foreach($row as $cell) echo '<td style="overflow-wrap:anywhere">'.esc_html($cell).'</td>';
        echo '</tr>';
    } ?></tbody></table>
    <form method="post"><?php wp_nonce_field('chguard_save'); ?><p><button class="button" name="guard_op" value="clear">Clear history</button></p></form>
    </div>
    <?php
}
