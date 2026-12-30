<?php
if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads and trims this plugin's own activity-log table.

/**
 * Website activity log (connector 1.4.0+).
 *
 * Records what happens on this WordPress site — administrator logins and how long the session lasted, user accounts,
 * content changes, plugin/theme/core updates and activations, key settings changes and media — into a small local
 * table, and hands the entries to Serplexa on the next check-in. Delivered rows are deleted locally.
 *
 * Nothing sensitive is recorded: no passwords, no cookies, no post content — only who did what, to which item, when,
 * and (for logins) how long the session lasted. The site owner can switch the log off in the plugin settings.
 */
class GSAI_Activity
{
    const DB_VERSION = 2;
    const MAX_ROWS = 5000;
    const BATCH = 200;

    /** Set once per request after a failed write triggers a table rebuild, so it is attempted at most once. */
    private static $healed = false;

    /** Options watched for changes (everything else is ignored). */
    const WATCHED_OPTIONS = array(
        'siteurl' => 'Site address (URL)', 'home' => 'WordPress address (URL)', 'blogname' => 'Site title',
        'blogdescription' => 'Tagline', 'admin_email' => 'Administration email', 'users_can_register' => 'Anyone can register',
        'default_role' => 'Default new-user role', 'permalink_structure' => 'Permalink structure', 'blog_public' => 'Search engine visibility',
        'template' => 'Active theme (template)', 'stylesheet' => 'Active theme', 'timezone_string' => 'Timezone', 'WPLANG' => 'Site language',
        'default_comment_status' => 'Allow comments by default', 'comment_registration' => 'Comment registration required',
    );

    const SKIP_POST_TYPES = array('revision', 'nav_menu_item', 'customize_changeset', 'oembed_cache', 'user_request', 'wp_global_styles', 'wp_template', 'wp_template_part', 'wp_navigation', 'scheduled-action', 'edd_log', 'shop_order_refund');

    public static function table()
    {
        global $wpdb;
        return $wpdb->prefix . 'gsai_activity';
    }

    public static function enabled()
    {
        $s = GSAI_Commands::settings();
        return !empty($s['activity_log']);
    }

    // ------------------------------------------------------------------ storage

    /**
     * Creates or updates the activity table. Returns true only when the table exists afterwards.
     *
     * @return bool
     */
    public static function install()
    {
        global $wpdb;
        $table = self::table();
        $charset = $wpdb->get_charset_collate();
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        // dbDelta() needs one field per line and two spaces after PRIMARY KEY.
        dbDelta("CREATE TABLE $table (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            event_time DATETIME NOT NULL,
            category VARCHAR(20) NOT NULL,
            action VARCHAR(40) NOT NULL,
            object_type VARCHAR(40) NULL,
            object_id BIGINT UNSIGNED NULL,
            label VARCHAR(255) NULL,
            detail VARCHAR(255) NULL,
            actor_id BIGINT UNSIGNED NULL,
            actor_login VARCHAR(100) NULL,
            actor_role VARCHAR(60) NULL,
            ip VARCHAR(45) NULL,
            user_agent VARCHAR(255) NULL,
            duration INT UNSIGNED NULL,
            PRIMARY KEY  (id)
        ) $charset;");
        // Record the schema version only once the table really exists; otherwise logging stays off and the next
        // call tries again (ready() returns false, add() writes nothing).
        $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- checks the table dbDelta() just created.
        if ($exists === $table) {
            update_option('gsai_activity_db', self::DB_VERSION, false);
            return true;
        }
        delete_option('gsai_activity_db');
        return false;
    }

    private static function ready()
    {
        if ((int)get_option('gsai_activity_db') === self::DB_VERSION) {
            return true;
        }
        if (get_transient('gsai_activity_db_retry')) {
            return false; // a recent attempt failed; try again later instead of on every request
        }
        if (!self::install()) {
            set_transient('gsai_activity_db_retry', 1, HOUR_IN_SECONDS);
            return false;
        }
        return true;
    }

    /** Writes one entry (never throws; the site must keep working even if logging fails). */
    public static function add($category, $action, array $data = array())
    {
        if (!self::enabled() || !GSAI_Credentials::is_connected()) {
            return 0;
        }
        try {
            if (!self::ready()) {
                return 0;
            }
            global $wpdb;
            $user = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
            $row = array(
                'event_time' => isset($data['time']) ? gmdate('Y-m-d H:i:s', (int)$data['time']) : gmdate('Y-m-d H:i:s'),
                'category' => substr((string)$category, 0, 20),
                'action' => substr((string)$action, 0, 40),
                'object_type' => isset($data['object_type']) ? substr((string)$data['object_type'], 0, 40) : null,
                'object_id' => isset($data['object_id']) ? (int)$data['object_id'] : null,
                'label' => isset($data['label']) ? substr(self::clean($data['label']), 0, 255) : null,
                'detail' => isset($data['detail']) ? substr(self::clean($data['detail']), 0, 255) : null,
                'actor_id' => isset($data['actor_id']) ? (int)$data['actor_id'] : ($user && $user->ID ? (int)$user->ID : null),
                'actor_login' => isset($data['actor_login']) ? substr((string)$data['actor_login'], 0, 100) : ($user && $user->ID ? substr((string)$user->user_login, 0, 100) : null),
                'actor_role' => isset($data['actor_role']) ? substr((string)$data['actor_role'], 0, 60) : ($user && $user->ID ? substr((string)(is_array($user->roles) && $user->roles ? reset($user->roles) : ''), 0, 60) : null),
                'ip' => isset($data['ip']) ? substr((string)$data['ip'], 0, 45) : self::ip(),
                'user_agent' => isset($data['user_agent']) ? substr((string)$data['user_agent'], 0, 255) : self::user_agent(),
                'duration' => isset($data['duration']) ? max(0, (int)$data['duration']) : null,
            );
            if ($row['actor_login'] === null) {
                // No signed-in user — attribute it to the background context so a cron/CLI/REST action is never mistaken
                // for a person. (A permanent delete at an odd hour from the server's own IP is usually WP emptying Trash.)
                if (defined('WP_CLI') && WP_CLI) {
                    $row['actor_login'] = 'wp-cli';
                } elseif (defined('DOING_CRON') && DOING_CRON) {
                    $row['actor_login'] = 'wp-cron';
                } elseif (defined('REST_REQUEST') && REST_REQUEST) {
                    $row['actor_login'] = 'rest-api';
                } else {
                    $row['actor_login'] = 'system';
                }
            }
            $ok = $wpdb->insert(self::table(), $row);
            if ($ok === false && !self::$healed) {
                // The write failed — almost always because the activity table was dropped or altered by a
                // security/optimization plugin, or a column is missing. $wpdb->insert() returns false here rather
                // than throwing, so without this the logging would silently stop forever. Rebuild the table once per
                // request and retry so it self-heals.
                self::$healed = true;
                self::install();
                $ok = $wpdb->insert(self::table(), $row);
            }
            if ($ok === false) {
                return 0;
            }
            $id = (int)$wpdb->insert_id;
            if ($id > 0 && $id % 50 === 0) {
                self::prune();
            }
            return $id;
        } catch (Throwable $e) {
            return 0;
        } catch (Exception $e) {
            return 0;
        }
    }

    private static function clean($value)
    {
        $value = wp_strip_all_tags(html_entity_decode((string)$value, ENT_QUOTES, 'UTF-8'));
        return trim(preg_replace('/\s+/', ' ', $value));
    }

    /** The browser/device string of the request making the change (empty for cron/CLI/background work). */
    private static function user_agent()
    {
        if (empty($_SERVER['HTTP_USER_AGENT'])) {
            return null;
        }
        $ua = trim((string)wp_strip_all_tags((string)wp_unslash($_SERVER['HTTP_USER_AGENT'])));
        return $ua !== '' ? substr($ua, 0, 255) : null;
    }

    private static function ip()
    {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        if (defined('GSAI_TRUST_PROXY') && GSAI_TRUST_PROXY && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $parts = explode(',', sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR'])));
            $ip = trim($parts[0]);
        }
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null;
    }

    private static function prune()
    {
        global $wpdb;
        $table = self::table();
        $keepFrom = (int)$wpdb->get_var($wpdb->prepare('SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET %d', $table, self::MAX_ROWS - 1)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own log table.
        if ($keepFrom > 0) {
            $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE id < %d', $table, $keepFrom)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own log table.
        }
    }

    /** @return array{events:array,last_id:int,pending:int} */
    public static function batch($limit = self::BATCH)
    {
        if (!self::enabled() || (int)get_option('gsai_activity_db') !== self::DB_VERSION) {
            return array('events' => array(), 'last_id' => 0, 'pending' => 0);
        }
        global $wpdb;
        $table = self::table();
        $limit = max(1, min(500, (int)$limit));
        $rows = $wpdb->get_results($wpdb->prepare('SELECT * FROM %i ORDER BY id ASC LIMIT %d', $table, $limit), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own log table.
        $events = array();
        $last = 0;
        foreach ((array)$rows as $r) {
            $last = (int)$r['id'];
            $events[] = array(
                'id' => (int)$r['id'], 'time' => $r['event_time'], 'category' => $r['category'], 'action' => $r['action'],
                'object_type' => $r['object_type'], 'object_id' => $r['object_id'] !== null ? (int)$r['object_id'] : null,
                'label' => $r['label'], 'detail' => $r['detail'], 'actor' => $r['actor_login'], 'actor_role' => $r['actor_role'],
                'ip' => $r['ip'], 'user_agent' => isset($r['user_agent']) ? $r['user_agent'] : null, 'duration' => $r['duration'] !== null ? (int)$r['duration'] : null,
            );
        }
        $pending = (int)$wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i', $table)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own log table.
        return array('events' => $events, 'last_id' => $last, 'pending' => $pending);
    }

    /** Deletes entries Serplexa has confirmed it stored. */
    public static function ack($lastId)
    {
        $lastId = (int)$lastId;
        if ($lastId <= 0 || (int)get_option('gsai_activity_db') !== self::DB_VERSION) {
            return 0;
        }
        global $wpdb;
        $n = (int)$wpdb->query($wpdb->prepare('DELETE FROM %i WHERE id <= %d', self::table(), $lastId)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own log table.
        update_option('gsai_activity_sent', time(), false);
        return $n;
    }

    public static function pending()
    {
        if ((int)get_option('gsai_activity_db') !== self::DB_VERSION) {
            return 0;
        }
        global $wpdb;
        return (int)$wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i', self::table())); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own log table.
    }

    public static function drop()
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i', self::table())); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- removes the plugin's own log table on uninstall.
        delete_option('gsai_activity_db');
        delete_option('gsai_activity_sessions');
        delete_option('gsai_activity_sent');
    }

    // ------------------------------------------------------------------ hooks

    public static function init_hooks()
    {
        // Logins, logouts and user accounts
        add_action('wp_login', array(__CLASS__, 'on_login'), 10, 2);
        add_action('clear_auth_cookie', array(__CLASS__, 'on_logout'));
        add_action('wp_login_failed', array(__CLASS__, 'on_login_failed'), 10, 1);
        add_action('user_register', array(__CLASS__, 'on_user_register'));
        add_action('delete_user', array(__CLASS__, 'on_user_delete'));
        add_action('set_user_role', array(__CLASS__, 'on_role_change'), 10, 3);
        // Content
        add_action('transition_post_status', array(__CLASS__, 'on_post_status'), 10, 3);
        add_action('post_updated', array(__CLASS__, 'on_post_updated'), 10, 3);
        add_action('before_delete_post', array(__CLASS__, 'on_post_delete'));
        // Updates, plugins and themes
        add_action('upgrader_process_complete', array(__CLASS__, 'on_upgrade'), 10, 2);
        add_action('activated_plugin', array(__CLASS__, 'on_plugin_activated'), 10, 2);
        add_action('deactivated_plugin', array(__CLASS__, 'on_plugin_deactivated'), 10, 2);
        add_action('deleted_plugin', array(__CLASS__, 'on_plugin_deleted'), 10, 2);
        add_action('switch_theme', array(__CLASS__, 'on_theme_switch'), 10, 3);
        add_action('_core_updated_successfully', array(__CLASS__, 'on_core_updated'));
        // Settings and media
        add_action('updated_option', array(__CLASS__, 'on_option'), 10, 3);
        add_action('add_attachment', array(__CLASS__, 'on_attachment_added'));
        add_action('delete_attachment', array(__CLASS__, 'on_attachment_deleted'));
    }

    public static function on_login($user_login, $user = null)
    {
        if (!($user instanceof WP_User)) {
            $user = get_user_by('login', $user_login);
        }
        if (!$user) {
            return;
        }
        $role = is_array($user->roles) && $user->roles ? (string)reset($user->roles) : '';
        $id = self::add('login', 'logged_in', array(
            'label' => $user->display_name ? $user->display_name : $user_login,
            'detail' => $role ? 'Role: ' . $role : null,
            'object_type' => 'user', 'object_id' => (int)$user->ID,
            'actor_id' => (int)$user->ID, 'actor_login' => $user_login, 'actor_role' => $role,
        ));
        $sessions = (array)get_option('gsai_activity_sessions', array());
        $sessions[(string)(int)$user->ID] = array('t' => time(), 'row' => $id, 'login' => $user_login, 'role' => $role, 'name' => $user->display_name);
        if (count($sessions) > 50) {
            $sessions = array_slice($sessions, -50, null, true);
        }
        update_option('gsai_activity_sessions', $sessions, false);
    }

    /** Logout: records the session length. clear_auth_cookie fires for both manual logouts and forced ones. */
    public static function on_logout($user_id = null)
    {
        $user_id = $user_id ? (int)$user_id : (function_exists('get_current_user_id') ? (int)get_current_user_id() : 0);
        if (!$user_id) {
            return;
        }
        $sessions = (array)get_option('gsai_activity_sessions', array());
        $key = (string)$user_id;
        if (!isset($sessions[$key])) {
            return;
        }
        $s = $sessions[$key];
        unset($sessions[$key]);
        update_option('gsai_activity_sessions', $sessions, false);
        $duration = max(0, time() - (int)$s['t']);
        self::add('login', 'logged_out', array(
            'label' => isset($s['name']) && $s['name'] ? $s['name'] : $s['login'],
            'detail' => 'Session length ' . self::human($duration),
            'object_type' => 'user', 'object_id' => $user_id, 'duration' => $duration,
            'actor_id' => $user_id, 'actor_login' => $s['login'], 'actor_role' => isset($s['role']) ? $s['role'] : null,
        ));
    }

    public static function on_login_failed($username)
    {
        // Nothing is stored unless the activity log is on and the site is connected.
        if (!self::enabled() || !GSAI_Credentials::is_connected()) {
            return;
        }
        // One entry per user/IP every 10 minutes keeps brute-force noise out of the log. The throttle is a single
        // transient holding at most 200 recent keys, so a flood of failed sign-ins cannot create rows without limit.
        $now  = time();
        $key  = md5(strtolower((string)$username) . '|' . (string)self::ip());
        $seen = get_transient('gsai_login_failed_seen');
        $seen = is_array($seen) ? $seen : array();
        foreach ($seen as $k => $t) {
            if ($now - (int)$t > 10 * MINUTE_IN_SECONDS) {
                unset($seen[$k]);
            }
        }
        if (isset($seen[$key]) || count($seen) >= 200) {
            return;
        }
        $seen[$key] = $now;
        set_transient('gsai_login_failed_seen', $seen, 10 * MINUTE_IN_SECONDS);
        self::add('login', 'login_failed', array('label' => substr((string)$username, 0, 100), 'detail' => 'Failed sign-in attempt', 'actor_login' => substr((string)$username, 0, 100)));
    }

    public static function on_user_register($user_id)
    {
        $u = get_userdata($user_id);
        self::add('user', 'created', array('label' => $u ? $u->user_login : ('#' . $user_id), 'detail' => $u && $u->roles ? 'Role: ' . reset($u->roles) : null, 'object_type' => 'user', 'object_id' => (int)$user_id));
    }

    public static function on_user_delete($user_id)
    {
        $u = get_userdata($user_id);
        self::add('user', 'deleted', array('label' => $u ? $u->user_login : ('#' . $user_id), 'object_type' => 'user', 'object_id' => (int)$user_id));
    }

    public static function on_role_change($user_id, $role, $old_roles)
    {
        $u = get_userdata($user_id);
        $old = is_array($old_roles) && $old_roles ? implode(', ', $old_roles) : 'none';
        if ($old === $role) {
            return;
        }
        self::add('user', 'role_changed', array('label' => $u ? $u->user_login : ('#' . $user_id), 'detail' => $old . ' → ' . $role, 'object_type' => 'user', 'object_id' => (int)$user_id));
    }

    private static function skip_post($post)
    {
        if (!$post instanceof WP_Post) {
            return true;
        }
        if (in_array($post->post_type, self::SKIP_POST_TYPES, true) || wp_is_post_revision($post->ID) || wp_is_post_autosave($post->ID)) {
            return true;
        }
        return in_array($post->post_status, array('auto-draft', 'inherit'), true);
    }

    private static function post_label($post)
    {
        $title = $post->post_title !== '' ? $post->post_title : ('#' . $post->ID);
        $obj = get_post_type_object($post->post_type);
        $type = $obj && isset($obj->labels->singular_name) ? $obj->labels->singular_name : $post->post_type;
        return array($title, $type);
    }

    public static function on_post_status($new_status, $old_status, $post)
    {
        if (self::skip_post($post) || $new_status === $old_status) {
            return;
        }
        list($title, $type) = self::post_label($post);
        $action = 'updated';
        if ($new_status === 'publish' && $old_status !== 'publish') $action = 'published';
        elseif ($new_status === 'trash') $action = 'trashed';
        elseif ($old_status === 'trash') $action = 'restored';
        elseif ($old_status === 'auto-draft' || $old_status === 'new') $action = 'created';
        elseif ($new_status === 'draft' && $old_status === 'publish') $action = 'unpublished';
        self::add('content', $action, array(
            'label' => $title, 'detail' => $type . ($old_status && $old_status !== 'new' ? ' · ' . $old_status . ' → ' . $new_status : ' · ' . $new_status),
            'object_type' => $post->post_type, 'object_id' => (int)$post->ID,
        ));
        $GLOBALS['gsai_activity_logged_post'] = (int)$post->ID;
    }

    public static function on_post_updated($post_id, $post_after, $post_before)
    {
        if (self::skip_post($post_after) || (isset($GLOBALS['gsai_activity_logged_post']) && $GLOBALS['gsai_activity_logged_post'] === (int)$post_id)) {
            return; // a status change for this post was already recorded in this request
        }
        if ($post_after->post_modified === $post_before->post_modified && $post_after->post_title === $post_before->post_title) {
            return;
        }
        list($title, $type) = self::post_label($post_after);
        $detail = $type;
        if ($post_after->post_title !== $post_before->post_title) {
            $detail .= ' · title changed';
        }
        self::add('content', 'updated', array('label' => $title, 'detail' => $detail, 'object_type' => $post_after->post_type, 'object_id' => (int)$post_id));
    }

    public static function on_post_delete($post_id)
    {
        $post = get_post($post_id);
        if (self::skip_post($post)) {
            return;
        }
        list($title, $type) = self::post_label($post);
        self::add('content', 'deleted', array('label' => $title, 'detail' => $type . ' · deleted permanently', 'object_type' => $post->post_type, 'object_id' => (int)$post_id));
    }

    public static function on_upgrade($upgrader, $extra)
    {
        $extra = (array)$extra;
        $type = isset($extra['type']) ? $extra['type'] : '';
        $action = isset($extra['action']) ? $extra['action'] : 'update';
        if ($type === 'plugin') {
            $items = array();
            if (!empty($extra['plugins'])) $items = (array)$extra['plugins'];
            elseif (!empty($extra['plugin'])) $items = array($extra['plugin']);
            foreach ($items as $file) {
                $data = function_exists('get_plugin_data') && file_exists(WP_PLUGIN_DIR . '/' . $file) ? get_plugin_data(WP_PLUGIN_DIR . '/' . $file, false, false) : array();
                self::add('plugin', $action === 'install' ? 'installed' : 'updated', array(
                    'label' => !empty($data['Name']) ? $data['Name'] : $file,
                    'detail' => !empty($data['Version']) ? 'Now version ' . $data['Version'] : null,
                    'object_type' => 'plugin',
                ));
            }
        } elseif ($type === 'theme') {
            $items = array();
            if (!empty($extra['themes'])) $items = (array)$extra['themes'];
            elseif (!empty($extra['theme'])) $items = array($extra['theme']);
            foreach ($items as $slug) {
                $theme = function_exists('wp_get_theme') ? wp_get_theme($slug) : null;
                self::add('theme', $action === 'install' ? 'installed' : 'updated', array(
                    'label' => $theme && $theme->exists() ? $theme->get('Name') : $slug,
                    'detail' => $theme && $theme->exists() ? 'Now version ' . $theme->get('Version') : null,
                    'object_type' => 'theme',
                ));
            }
        } elseif ($type === 'core') {
            self::add('core', 'updated', array('label' => 'WordPress core', 'detail' => 'Now version ' . get_bloginfo('version'), 'object_type' => 'core'));
        }
    }

    public static function on_plugin_activated($plugin, $network = false)
    {
        $data = function_exists('get_plugin_data') && file_exists(WP_PLUGIN_DIR . '/' . $plugin) ? get_plugin_data(WP_PLUGIN_DIR . '/' . $plugin, false, false) : array();
        self::add('plugin', 'activated', array('label' => !empty($data['Name']) ? $data['Name'] : $plugin, 'detail' => !empty($data['Version']) ? 'Version ' . $data['Version'] : null, 'object_type' => 'plugin'));
    }

    public static function on_plugin_deactivated($plugin, $network = false)
    {
        $data = function_exists('get_plugin_data') && file_exists(WP_PLUGIN_DIR . '/' . $plugin) ? get_plugin_data(WP_PLUGIN_DIR . '/' . $plugin, false, false) : array();
        self::add('plugin', 'deactivated', array('label' => !empty($data['Name']) ? $data['Name'] : $plugin, 'object_type' => 'plugin'));
    }

    public static function on_plugin_deleted($plugin, $deleted = true)
    {
        if ($deleted) {
            self::add('plugin', 'deleted', array('label' => (string)$plugin, 'object_type' => 'plugin'));
        }
    }

    public static function on_theme_switch($new_name, $new_theme = null, $old_theme = null)
    {
        $old = $old_theme && method_exists($old_theme, 'get') ? $old_theme->get('Name') : '';
        self::add('theme', 'switched', array('label' => (string)$new_name, 'detail' => $old ? 'Was ' . $old : null, 'object_type' => 'theme'));
    }

    public static function on_core_updated($version)
    {
        self::add('core', 'updated', array('label' => 'WordPress core', 'detail' => 'Now version ' . $version, 'object_type' => 'core'));
    }

    public static function on_option($option, $old_value, $value)
    {
        if (!isset(self::WATCHED_OPTIONS[$option])) {
            return;
        }
        $from = self::scalar($old_value);
        $to = self::scalar($value);
        if ($from === $to) {
            return;
        }
        self::add('setting', 'changed', array(
            'label' => self::WATCHED_OPTIONS[$option],
            'detail' => ($from === '' ? '(empty)' : $from) . ' → ' . ($to === '' ? '(empty)' : $to),
            'object_type' => 'option',
        ));
    }

    private static function scalar($value)
    {
        if (is_scalar($value)) {
            return substr(self::clean($value), 0, 90);
        }
        return '(changed)';
    }

    public static function on_attachment_added($post_id)
    {
        $file = get_post_meta($post_id, '_wp_attached_file', true);
        self::add('media', 'uploaded', array('label' => get_the_title($post_id) ? get_the_title($post_id) : basename((string)$file), 'detail' => (string)$file, 'object_type' => 'attachment', 'object_id' => (int)$post_id));
    }

    public static function on_attachment_deleted($post_id)
    {
        $file = get_post_meta($post_id, '_wp_attached_file', true);
        self::add('media', 'deleted', array('label' => get_the_title($post_id) ? get_the_title($post_id) : basename((string)$file), 'detail' => (string)$file, 'object_type' => 'attachment', 'object_id' => (int)$post_id));
    }

    public static function human($seconds)
    {
        $seconds = max(0, (int)$seconds);
        if ($seconds < 60) return $seconds . 's';
        if ($seconds < 3600) return floor($seconds / 60) . 'm ' . ($seconds % 60) . 's';
        return floor($seconds / 3600) . 'h ' . floor(($seconds % 3600) / 60) . 'm';
    }
}
