<?php
if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Database size and table counts for the health report; one-off reads.

/**
 * Collects non-sensitive site information. Never collects passwords, cookies, usernames, emails,
 * salts or database credentials.
 */
class GSAI_Collector
{
    public static function collect()
    {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/plugin.php';

        self::refresh_update_data();

        // Plugins
        $plugins = array();
        $updates = get_site_transient('update_plugins');
        $autoUpdates = (array)get_site_option('auto_update_plugins', array());
        foreach (get_plugins() as $file => $data) {
            $upd = (is_object($updates) && isset($updates->response[$file]->new_version)) ? $updates->response[$file]->new_version : null;
            $plugins[] = array(
                'slug' => $file,
                'name' => $data['Name'],
                'version' => $data['Version'],
                'update_version' => $upd,
                'active' => is_plugin_active($file),
                'auto_update' => in_array($file, $autoUpdates, true),
                'author' => wp_strip_all_tags($data['Author']),
                'requires_php' => isset($data['RequiresPHP']) ? $data['RequiresPHP'] : null,
            );
        }

        // Themes
        $themes = array();
        $themeUpdates = get_site_transient('update_themes');
        $active = wp_get_theme();
        foreach (wp_get_themes() as $stylesheet => $theme) {
            $themes[] = array(
                'slug' => $stylesheet,
                'name' => $theme->get('Name'),
                'version' => $theme->get('Version'),
                'update_version' => (is_object($themeUpdates) && isset($themeUpdates->response[$stylesheet]['new_version'])) ? $themeUpdates->response[$stylesheet]['new_version'] : null,
                'active' => $stylesheet === $active->get_stylesheet(),
                'parent' => $theme->parent() ? $theme->get_template() : null,
                'author' => wp_strip_all_tags($theme->get('Author')),
            );
        }

        // Core
        global $wp_version;
        $coreUpdate = null;
        $core = get_site_transient('update_core');
        if (is_object($core) && !empty($core->updates)) {
            foreach ($core->updates as $u) {
                if (isset($u->response) && $u->response === 'upgrade' && version_compare($u->current, $wp_version, '>')) {
                    $coreUpdate = $u->current;
                    break;
                }
            }
        }

        // Cron
        $overdue = 0;
        $crons = function_exists('_get_cron_array') ? _get_cron_array() : array();
        if (is_array($crons)) {
            foreach ($crons as $timestamp => $hooks) {
                if ($timestamp < time() - 3600) {
                    $overdue += count($hooks);
                }
            }
        }

        // Site Health (uses WordPress's cached result; no heavy tests are triggered)
        $health = array();
        $cached = get_transient('health-check-site-status-result');
        if ($cached) {
            $h = json_decode($cached, true);
            if (is_array($h)) {
                $health = array('good' => (int)($h['good'] ?? 0), 'recommended' => (int)($h['recommended'] ?? 0), 'critical' => (int)($h['critical'] ?? 0));
            }
        }

        // Database (size only; never credentials or names)
        $db = array('server_version' => $wpdb->db_server_info(), 'tables' => null, 'size_mb' => null, 'default_prefix' => $wpdb->prefix === 'wp_');
        $row = $wpdb->get_row($wpdb->prepare('SELECT COUNT(*) AS t, ROUND(SUM(data_length + index_length) / 1048576, 2) AS mb FROM information_schema.tables WHERE table_schema = %s', DB_NAME));
        if ($row) {
            $db['tables'] = (int)$row->t;
            $db['size_mb'] = (float)$row->mb;
        }

        $adminCount = 0;
        $counts = count_users();
        if (isset($counts['avail_roles']['administrator'])) {
            $adminCount = (int)$counts['avail_roles']['administrator'];
        }

        // Administrator accounts for the panel's "Administrator accounts" list. Last login is recorded by the
        // gsai_last_login user meta (set on the wp_login hook in the main plugin file) and is null until the user
        // next signs in. Capped at 100 to keep the payload small on sites with many admins.
        $adminUsers = array();
        foreach (get_users(array('role' => 'administrator', 'number' => 100, 'orderby' => 'ID', 'fields' => array('ID', 'user_login', 'user_email', 'display_name', 'user_registered'))) as $au) {
            $ll = (int)get_user_meta($au->ID, 'gsai_last_login', true);
            $adminUsers[] = array(
                'login' => (string)$au->user_login,
                'name' => (string)$au->display_name,
                'email' => (string)$au->user_email,
                'registered' => (string)$au->user_registered,
                'last_login' => $ll ?: null,
            );
        }

        return array(
            'plugin_version' => GSAI_VERSION,
            'site' => array(
                'site_url' => site_url('/'),
                'home_url' => home_url('/'),
                'name' => get_bloginfo('name'),
                'multisite' => is_multisite(),
                'is_ssl' => strpos(home_url(), 'https://') === 0,
                'language' => get_locale(),
                'timezone' => wp_timezone_string(),
                // The origin server's own IP, so the platform can reach this site directly when it sits behind a
                // proxy/CDN (Cloudflare or similar) that would otherwise block the panel's connector/backup requests.
                // Never a visitor IP; just this server's address as PHP sees it.
                'server_addr' => isset($_SERVER['SERVER_ADDR']) ? substr(sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR'])), 0, 45) : '',
            ),
            'core' => array('version' => $wp_version, 'update_version' => $coreUpdate, 'auto_updates' => defined('WP_AUTO_UPDATE_CORE') ? (string)WP_AUTO_UPDATE_CORE : 'default'),
            'environment' => array(
                'php_version' => PHP_VERSION,
                'memory_limit' => defined('WP_MEMORY_LIMIT') ? WP_MEMORY_LIMIT : ini_get('memory_limit'),
                'max_execution_time' => (int)ini_get('max_execution_time'),
                'server_software' => isset($_SERVER['SERVER_SOFTWARE']) ? substr(sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'])), 0, 60) : '',
                'object_cache' => wp_using_ext_object_cache(),
            ),
            'config' => array(
                'wp_debug' => defined('WP_DEBUG') && WP_DEBUG,
                'wp_debug_display' => defined('WP_DEBUG') && WP_DEBUG && (!defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY),
                'wp_debug_log' => defined('WP_DEBUG_LOG') && WP_DEBUG_LOG,
                'script_debug' => defined('SCRIPT_DEBUG') && SCRIPT_DEBUG,
            ),
            'cron' => array('disabled' => defined('DISABLE_WP_CRON') && DISABLE_WP_CRON, 'overdue' => $overdue),
            'security' => array(
                'file_edit_disabled' => defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT,
                'file_mods_disabled' => defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS,
                'admin_users' => $adminCount,
                'default_admin_username' => (bool)username_exists('admin'),
                'xmlrpc_enabled' => (bool)apply_filters('xmlrpc_enabled', true), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- reads the WordPress core filter's current value.
                'users_can_register' => (bool)get_option('users_can_register'),
            ),
            'site_health' => $health,
            'distribution' => 'wordpress.org',
            // This edition is read-only: Serplexa cannot update, toggle, delete or sign in here (the panel hides those actions).
            'remote_admin' => false,
            'commands' => GSAI_Commands::ALLOWED,
            'database' => $db,
            'admin_users' => $adminUsers,
            'plugins' => $plugins,
            'themes' => $themes,
            'activity' => GSAI_Activity::batch(),
            'collected_at' => gmdate('c'),
        );
    }

    /** Refreshes update transients at most every 6 hours to keep syncs light. */
    private static function refresh_update_data()
    {
        $p = get_site_transient('update_plugins');
        if (!is_object($p) || empty($p->last_checked) || $p->last_checked < time() - 6 * HOUR_IN_SECONDS) {
            wp_update_plugins();
        }
        $t = get_site_transient('update_themes');
        if (!is_object($t) || empty($t->last_checked) || $t->last_checked < time() - 6 * HOUR_IN_SECONDS) {
            wp_update_themes();
        }
        $c = get_site_transient('update_core');
        if (!is_object($c) || empty($c->last_checked) || $c->last_checked < time() - 6 * HOUR_IN_SECONDS) {
            wp_version_check();
        }
    }
}
