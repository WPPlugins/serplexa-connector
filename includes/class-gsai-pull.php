<?php
if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup export: reads raw tables and information_schema directly; each query runs once per backup request, so object caching does not apply.

/**
 * Pull backup API (connector 1.3.0+).
 *
 * The Serplexa backup server builds the zip and the .sql file itself. This site
 * only answers short, independent requests — list a folder, send some file bytes, send the next rows of a table — each
 * bounded to a few seconds, so PHP execution limits, killed background processes and disk quotas on the website server
 * no longer matter. Nothing is written to the website's disk.
 *
 * Routes (REST-independent, so "disable REST API" and REST firewalls do not affect backups):
 *   POST {home}/?gsai_pull={op}                                    (primary)
 *   POST {site}/wp-admin/admin-ajax.php?action=gsai_pull&gsai_pull={op}   (fallback)
 *
 * Authentication: a per-backup token registered by Serplexa through the signed `pull_open` operation (see GSAI_Rest).
 *   X-GSAI-Job: <backup id>   X-GSAI-Timestamp   X-GSAI-Nonce
 *   X-GSAI-Signature: HMAC-SHA256(token, "PULL\n<op>\n<job>\n<ts>\n<nonce>\n<sha256(body)>")
 * Tokens expire, are bound to one backup and its type (files and/or database), and nonces are single-use.
 *
 * Response: "GSP1" followed by frames [uint32 header length][JSON header][payload of header.n bytes]. The last frame is
 * {"t":"end","mac":HMAC(token, "GSP1-END\n<nonce>\n" . sha256(all preceding bytes))} so the caller detects truncated
 * or tampered responses.
 */
class GSAI_Pull
{
    const OPTION = 'gsai_pull_jobs';
    const OPS = array('info', 'list', 'read', 'db');
    const MAX_SEGMENT = 8388608;      // largest single file segment per request (8 MB)
    const MAX_RESPONSE = 33554432;    // hard cap per response (32 MB)
    const STORE_EXT = array('jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'mp4', 'm4v', 'mov', 'webm', 'mp3', 'm4a', 'ogg', 'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'woff', 'woff2', 'pdf', 'docx', 'xlsx', 'pptx', 'jar', 'heic', 'zst', 'br');

    private static $token;
    private static $nonce;
    private static $jobId = 0;
    private static $hash;
    private static $started;

    // ------------------------------------------------------------------ job registry (called through GSAI_Rest, signed by Serplexa)

    public static function jobs()
    {
        $jobs = get_option(self::OPTION, array());
        return is_array($jobs) ? $jobs : array();
    }

    public static function open(array $data)
    {
        $id = (int)($data['backup_id'] ?? 0);
        $token = (string)($data['token'] ?? '');
        $type = in_array($data['type'] ?? '', array('full', 'files', 'database'), true) ? $data['type'] : '';
        if ($id <= 0 || !preg_match('/^[a-f0-9]{64}$/', $token) || $type === '') {
            return array('ok' => false, 'message' => 'Invalid backup request.');
        }
        $s = GSAI_Commands::settings();
        if (empty($s['allow_backups'])) {
            return array('ok' => false, 'message' => 'Backups are turned off in Settings > Serplexa on this site.');
        }
        $excludes = array();
        foreach (array_slice((array)($data['excludes'] ?? array()), 0, 80) as $e) {
            $e = trim(str_replace('\\', '/', (string)$e), " /\t");
            if ($e !== '' && strpos($e, '..') === false) {
                $excludes[] = $e;
            }
        }
        // Database tables the panel wants skipped from the dump (bloat: logs, sessions, firewall traffic …).
        // Patterns only — table names/globs, no SQL. Built-in defaults are added on top in info().
        $db_excludes = array();
        foreach (array_slice((array)($data['db_excludes'] ?? array()), 0, 100) as $e) {
            $e = trim(preg_replace('/[^A-Za-z0-9_*?.\-]/', '', (string)$e));
            if ($e !== '') $db_excludes[] = $e;
        }
        $expires = min(time() + 3 * DAY_IN_SECONDS, max(time() + HOUR_IN_SECONDS, (int)($data['expires'] ?? 0)));
        $jobs = array_filter(self::jobs(), function ($j) { return (int)($j['expires'] ?? 0) > time(); });
        // Extra roots: absolute paths outside ABSPATH that the panel wants included in the backup
        // (e.g. WP_CONTENT_DIR on Flywheel). Each root gets a mapping name used in relative paths.
        $extra_roots = array();
        foreach (array_slice((array)($data['extra_roots'] ?? array()), 0, 10) as $er) {
            $name = isset($er['name']) ? preg_replace('/[^A-Za-z0-9._\-]/', '', (string)$er['name']) : '';
            $path = isset($er['path']) ? rtrim(str_replace('\\', '/', (string)$er['path']), '/') : '';
            if ($name !== '' && $path !== '' && strpos($path, '..') === false && $path[0] === '/') {
                $real = @realpath($path);
                if ($real !== false && is_dir($real)) {
                    $extra_roots[] = array('name' => $name, 'real' => rtrim($real, '/'));
                } elseif (is_dir($path)) {
                    // realpath() failed (Flywheel etc.) — use the raw path directly.
                    $extra_roots[] = array('name' => $name, 'real' => rtrim($path, '/'));
                }
            }
        }
        $jobs[$id] = array('token' => GSAI_Credentials::seal($token), 'type' => $type, 'excludes' => $excludes, 'db_excludes' => $db_excludes, 'extra_roots' => $extra_roots, 'expires' => $expires, 'opened' => time());
        if (count($jobs) > 5) {
            uasort($jobs, function ($a, $b) { return $b['opened'] - $a['opened']; });
            $jobs = array_slice($jobs, 0, 5, true);
        }
        update_option(self::OPTION, $jobs, false);
        self::cleanup_nonces();
        return array('ok' => true, 'expires' => $expires, 'server_time' => time(), 'routes' => self::routes());
    }

    public static function close(array $data)
    {
        $jobs = self::jobs();
        unset($jobs[(int)($data['backup_id'] ?? 0)]);
        update_option(self::OPTION, $jobs, false);
        self::cleanup_nonces(true);
        return array('ok' => true);
    }

    /**
     * Ends every open backup session at once: the per-backup tokens and their single-use markers are deleted, so
     * any request that was still in flight is refused from then on. Called when the site is disconnected and when
     * an administrator turns backups off in Settings > Serplexa.
     */
    public static function revoke_all()
    {
        delete_option(self::OPTION);
        self::cleanup_nonces(true);
    }

    public static function routes()
    {
        return array(
            'primary' => home_url('/') . (strpos(home_url('/'), '?') === false ? '?' : '&') . 'gsai_pull=',
            'fallback' => admin_url('admin-ajax.php?action=gsai_pull&gsai_pull='),
        );
    }

    // ------------------------------------------------------------------ request handling

    public static function maybe_handle()
    {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- server-to-server request from the Serplexa backup server, authenticated below by an HMAC signature with a per-backup token; no browser session is involved.
        if (!isset($_GET['gsai_pull']) || !isset($_SERVER['REQUEST_METHOD']) || 'POST' !== $_SERVER['REQUEST_METHOD']) {
            return;
        }
        $op = sanitize_key(wp_unslash($_GET['gsai_pull']));
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- standard constant read by page-cache plugins.
        }
        self::$started = microtime(true);
        $body = (string)file_get_contents('php://input', false, null, 0, 1048577);
        $h = function ($name) {
            $k = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
            return isset($_SERVER[$k]) ? trim(sanitize_text_field(wp_unslash($_SERVER[$k]))) : '';
        };
        $jobId = $h('X-GSAI-Job');
        $ts = $h('X-GSAI-Timestamp');
        $nonce = $h('X-GSAI-Nonce');
        $sig = strtolower($h('X-GSAI-Signature'));

        if (!in_array($op, self::OPS, true)) {
            self::fail_json(404, 'gsai_pull_unknown', 'Unknown operation.');
        }
        if (strlen($body) > 1048576) {
            self::fail_json(413, 'gsai_pull_size', 'Request too large.');
        }
        if (!ctype_digit($jobId) || !ctype_digit($ts) || !preg_match('/^[A-Za-z0-9_\-]{16,64}$/', $nonce) || !preg_match('/^[a-f0-9]{64}$/', $sig)) {
            self::fail_json(401, 'gsai_pull_auth', 'Missing authentication.');
        }
        // Consent can be withdrawn at any time: once the site is disconnected or backups are turned off, no open
        // backup session is honoured, even one whose token has not expired yet.
        $settings = GSAI_Commands::settings();
        if (!GSAI_Credentials::is_connected() || empty($settings['allow_backups'])) {
            self::revoke_all();
            self::fail_json(403, 'gsai_pull_off', 'Backups are not allowed on this site (disconnected, or turned off in Settings > Serplexa).');
        }
        $jobs = self::jobs();
        $job = $jobs[(int)$jobId] ?? null;
        if (!$job || (int)$job['expires'] < time()) {
            self::fail_json(401, 'gsai_pull_job', 'This backup is not open on the website (it expired, finished or was cancelled).');
        }
        if (abs(time() - (int)$ts) > 300) {
            self::fail_json(401, 'gsai_pull_clock', 'Request timestamp outside the allowed window.');
        }
        $token = GSAI_Credentials::unseal($job['token']);
        if (!$token || !hash_equals(hash_hmac('sha256', "PULL\n" . $op . "\n" . $jobId . "\n" . $ts . "\n" . $nonce . "\n" . hash('sha256', $body), $token), $sig)) {
            self::fail_json(401, 'gsai_pull_auth', 'Authentication failed.');
        }
        global $wpdb;
        $inserted = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", 'gsai_pn_' . sha1($jobId . '|' . $nonce), (string)time()));
        if ($inserted !== 1) {
            self::fail_json(401, 'gsai_pull_replay', 'Replay detected.');
        }
        if (wp_rand(1, 200) === 1) {
            self::cleanup_nonces();
        }
        $data = json_decode($body, true);
        $data = is_array($data) ? GSAI_REST::sanitize_body($data) : array();
        $needFiles = in_array($op, array('list', 'read'), true);
        if (($needFiles && $job['type'] === 'database') || ($op === 'db' && $job['type'] === 'files')) {
            self::fail_json(403, 'gsai_pull_scope', 'This backup does not include ' . ($op === 'db' ? 'the database' : 'files') . '.');
        }

        self::$token = $token;
        self::$nonce = $nonce;
        self::$jobId = (int)$jobId;
        $budget = max(1.0, min(20.0, (float)($data['budget'] ?? 8)));
        if (function_exists('set_time_limit')) {
            @set_time_limit((int)ceil($budget) + 30); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- bounded by the request's own time budget (max 20 s) plus a margin.
        }
        self::begin();
        try {
            switch ($op) {
                case 'info':
                    self::cleanup_nonces();
                    self::frame(array('t' => 'json'), wp_json_encode(self::info($job)));
                    break;
                case 'list':
                    self::frame(array('t' => 'json'), wp_json_encode(self::list_dirs($data, $job, $budget)));
                    break;
                case 'read':
                    self::read_files($data, $job, $budget);
                    break;
                case 'db':
                    self::db($data, $budget);
                    break;
            }
        } catch (Throwable $e) {
            self::frame(array('t' => 'error', 'message' => substr($e->getMessage(), 0, 500)));
        }
        self::stats((int)$jobId, $op);
        self::finish();
    }

    private static function fail_json($code, $err, $message)
    {
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        status_header($code);
        nocache_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('X-GSAI-Pull: 1');
        echo wp_json_encode(array('gsai_pull' => 1, 'ok' => false, 'code' => $err, 'message' => $message, 'server_time' => time(), 'plugin_version' => GSAI_VERSION));
        exit;
    }

    private static function begin()
    {
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        @ini_set('zlib.output_compression', 'Off'); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- the binary backup stream must not be re-compressed by PHP (it carries its own checksum).
        if (function_exists('apache_setenv')) {
            @apache_setenv('no-gzip', '1');
        }
        status_header(200);
        header('Content-Type: application/octet-stream');
        header('Cache-Control: no-store, private');
        header('X-GSAI-Pull: 1');
        header('X-Accel-Buffering: no');
        header('X-LiteSpeed-Cache-Control: no-cache');
        header('X-Content-Type-Options: nosniff');
        self::$hash = hash_init('sha256');
        self::emit('GSP1');
    }

    private static function emit($bytes)
    {
        hash_update(self::$hash, $bytes);
        echo $bytes; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- binary backup frame (Content-Type: application/octet-stream) sent to the signed backup server, not HTML.
    }

    private static function frame(array $header, $payload = '')
    {
        $header['n'] = strlen($payload);
        $json = wp_json_encode($header);
        self::emit(pack('N', strlen($json)) . $json);
        if ($payload !== '') {
            self::emit($payload);
        }
        flush();
    }

    private static function finish()
    {
        $mac = hash_hmac('sha256', "GSP1-END\n" . self::$nonce . "\n" . hash_final(self::$hash), self::$token);
        $json = wp_json_encode(array('t' => 'end', 'n' => 0, 'mac' => $mac, 'ms' => (int)round((microtime(true) - self::$started) * 1000)));
        echo pack('N', strlen($json)) . $json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- binary frame, see emit().
        flush();
        exit;
    }

    private static function out_of_time($budget)
    {
        return microtime(true) - self::$started > $budget;
    }

    private static function cleanup_nonces($all = false)
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d LIMIT 5000", $wpdb->esc_like('gsai_pn_') . '%', $all && !self::jobs() ? time() + 1 : time() - 900));
        $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) < %d LIMIT 5000", $wpdb->esc_like('gsai_ps_') . '%', $all && !self::jobs() ? time() + 1 : time() - 86400));
    }

    private static function stats($jobId, $op)
    {
        $s = get_option('gsai_pull_stats', array());
        $s = is_array($s) ? $s : array();
        if ((int)($s['job'] ?? 0) !== $jobId) {
            $s = array('job' => $jobId, 'first' => time(), 'requests' => 0);
        }
        $s['requests'] = (int)$s['requests'] + 1;
        if (empty($s['saved']) || $s['saved'] < time() - 20 || $op === 'info') {
            $s['last'] = time();
            $s['op'] = $op;
            $s['saved'] = time();
            update_option('gsai_pull_stats', $s, false);
        }
    }

    // ------------------------------------------------------------------ info

    private static function info(array $job)
    {
        global $wpdb, $wp_version;
        $out = array(
            'ok' => true, 'plugin_version' => GSAI_VERSION, 'server_time' => time(), 'protocol' => 1,
            'home_url' => home_url('/'), 'site_url' => site_url('/'), 'wp_version' => $wp_version,
            'root_name' => basename(untrailingslashit(ABSPATH)),
            'php' => array('version' => PHP_VERSION, 'max_execution_time' => (int)ini_get('max_execution_time'), 'memory_limit' => (string)ini_get('memory_limit')),
            'zlib' => function_exists('gzdeflate'), 'type' => $job['type'], 'excludes' => self::excludes($job), 'extra_roots' => (array)($job['extra_roots'] ?? array()),
        );
        if ($job['type'] !== 'files') {
            $tables = array();
            $views = array();
            $excluded = array();
            // Tables the panel + built-in defaults want skipped. Filtering the manifest here means the agent never
            // asks for those tables, so they are simply absent from the dump — no wasted transfer, no stall on a
            // bloated log/session table. Essential WordPress/WooCommerce tables are protected from accidental globs.
            $patterns = array_merge(self::db_default_excludes(), (array)($job['db_excludes'] ?? array()));
            $prefix = (string)$wpdb->prefix;
            foreach ((array)$wpdb->get_results($wpdb->prepare('SELECT TABLE_NAME, TABLE_TYPE, TABLE_ROWS, DATA_LENGTH, AVG_ROW_LENGTH FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME', DB_NAME), ARRAY_A) as $t) {
                if ($t['TABLE_TYPE'] === 'VIEW') {
                    $views[] = $t['TABLE_NAME'];
                } elseif (self::db_table_excluded($t['TABLE_NAME'], $patterns, $prefix)) {
                    $excluded[] = array('name' => $t['TABLE_NAME'], 'bytes' => (int)$t['DATA_LENGTH']);
                } else {
                    $tables[] = array('name' => $t['TABLE_NAME'], 'rows' => (int)$t['TABLE_ROWS'], 'bytes' => (int)$t['DATA_LENGTH'], 'avg' => (int)$t['AVG_ROW_LENGTH']);
                }
            }
            if (!$tables && !$excluded) {
                foreach ((array)$wpdb->get_results('SHOW FULL TABLES', ARRAY_N) as $row) {
                    if ($row[1] === 'VIEW') { $views[] = $row[0]; }
                    elseif (self::db_table_excluded($row[0], $patterns, $prefix)) { $excluded[] = array('name' => $row[0], 'bytes' => 0); }
                    else { $tables[] = array('name' => $row[0], 'rows' => 0, 'bytes' => 0, 'avg' => 0); }
                }
            }
            $out['db'] = array('tables' => $tables, 'views' => $views, 'excluded' => $excluded, 'prefix' => $wpdb->prefix, 'server' => $wpdb->db_server_info());
        }
        return $out;
    }

    // ------------------------------------------------------------------ files

    public static function root()
    {
        return untrailingslashit(ABSPATH);
    }

    public static function excludes(array $job)
    {
        $root = self::root();
        // When WP_CONTENT_DIR is outside ABSPATH, str_replace does nothing useful;
        // use the basename so exclude patterns match the remapped relative paths.
        $cdi = self::content_dir_outside();
        $content = $cdi ? $cdi['name'] : trim(str_replace($root, '', WP_CONTENT_DIR), '/');
        $list = array(
            $content . '/gsai-backup-*', $content . '/cache', $content . '/et-cache', $content . '/litespeed', $content . '/wflogs',
            $content . '/updraft', $content . '/ai1wm-backups', $content . '/backups-dup-lite', $content . '/backups-dup-pro',
            $content . '/backup-db', $content . '/uploads/backwpup-*', $content . '/upgrade', $content . '/debug.log',
            // Loose archive files dropped in the web root (manual backups, migration/export zips, downloads) are
            // large and never worth backing up. is_excluded() matches with FNM_PATHNAME, so '*' does not cross '/'
            // — this hits only *.zip sitting directly in the site root, not nested plugin/theme assets.
            '*.zip',
            // wp-config.php holds the database password and the authentication keys and salts; it is never copied.
            // is_secret_file() also refuses copies of it (wp-config.php.bak, .env, …) and any file holding the keys.
            'wp-config.php',
        );
        return array_values(array_unique(array_merge($list, (array)$job['excludes'])));
    }

    private static function is_excluded($rel, array $excludes)
    {
        // Never list or copy wp-config.php, any copy or variant of it, or other files that commonly hold secrets.
        if (self::is_secret_name($rel)) {
            return true;
        }
        foreach ($excludes as $ex) {
            if ($rel === $ex || fnmatch($ex, $rel, FNM_PATHNAME) || strpos($rel, $ex . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * True for file or folder names that commonly hold the site's secrets, in any folder: wp-config.php and every
     * copy or variant of it (wp-config.php.bak, wp-config-old.php, wp-config.php~, .wp-config.php.swp, ...),
     * environment files (.env, .env.production, production.env), password and key files, database dumps
     * (whose session tokens and keys never pass the database export's filter) and version-control folders.
     */
    public static function is_secret_name($rel)
    {
        $base = strtolower(basename(str_replace('\\', '/', (string)$rel)));
        if ($base === '') {
            return false;
        }
        if (strpos($base, 'wp-config') !== false) {
            return true;
        }
        if ($base === '.env' || strpos($base, '.env.') === 0 || substr($base, -4) === '.env') {
            return true;
        }
        if (in_array($base, array('.htpasswd', '.git', '.svn', '.hg', '.ssh', '.aws', '.netrc', '.pgpass', '.my.cnf', 'auth.json', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519'), true)) {
            return true;
        }
        return (bool)preg_match('/\.(pem|key|p12|pfx|kdbx|sql|sql\.gz|sql\.zip|sql\.bz2|sqlite|sqlite3|db)$/', $base);
    }

    /**
     * True when text contains WordPress authentication keys or salts (or the database password) in any of the forms a
     * configuration file uses, wherever it appears on a line:
     *  - define( 'AUTH_KEY', '...' ), including after other code such as if ( ! defined( 'AUTH_KEY' ) ), \define(),
     *    any letter case and line breaks between the arguments;
     *  - const AUTH_KEY = '...';
     *  - assignments and key/value pairs: AUTH_KEY=..., export WP_AUTH_KEY="...", AUTH_KEY: ..., "AUTH_KEY": "...",
     *    'AUTH_KEY' => '...', $_ENV['AUTH_KEY'] = '...', putenv( 'AUTH_KEY=...' ).
     * Values may contain any character, including $. A match is ignored only when the line it is on is a comment
     * (starts with *, //, # or slash-star: documentation examples in WordPress core) or the value is a clear
     * placeholder (see is_placeholder()).
     */
    public static function has_secrets($text)
    {
        if (!is_string($text) || $text === '' || !preg_match('/(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)|DB_PASSWORD/i', $text)) {
            return false;
        }
        $keys = '(?:WP_)?(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)';
        $lit = '([\'"])((?:\\\\.|(?!\1).)%s?)\1'; // a quoted literal: group 1 = quote, group 2 = value; %s = minimum length
        $patterns = array(
            // define( 'AUTH_KEY', '...' ) / define( 'DB_PASSWORD', '...' ) anywhere in a statement.
            array('/\\\\?define\s*\(\s*[\'"](?:' . $keys . '|DB_PASSWORD)[\'"]\s*,\s*' . sprintf($lit, '{1,}') . '/is', 2),
            // const AUTH_KEY = '...';
            array('/\bconst\s+(?:' . $keys . '|DB_PASSWORD)\s*=\s*' . sprintf($lit, '{1,}') . '/is', 2),
            // NAME = value, NAME: value, "NAME": "value", 'NAME' => 'value', $_ENV['NAME'] = 'value', putenv('NAME=value').
            // Upper-case names only (constants and environment variables, never a PHP $variable such as $auth_key).
            array('/(?<![\$\w])' . $keys . '[\'"]?\]?[ \t]*(?:=>|=|:)[ \t]*[\'"]?([^\s\'"]{16,})/', 1),
        );
        foreach ($patterns as $pat) {
            if (!preg_match_all($pat[0], $text, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                continue;
            }
            foreach ($m as $hit) {
                $value = $hit[$pat[1]][0];
                if (self::is_placeholder($value) || self::in_comment_line($text, $hit[0][1])) {
                    continue;
                }
                return true;
            }
        }
        return false;
    }

    /** True when the match at offset $pos sits in a comment line: one starting with // or #, or with slash-star or * and not closed before the match. */
    private static function in_comment_line($text, $pos)
    {
        $start = strrpos(substr($text, 0, $pos), "\n");
        $prefix = substr($text, $start === false ? 0 : $start + 1, $pos - ($start === false ? 0 : $start + 1));
        if (preg_match('~^\s*(?://|#)~', $prefix)) {
            return true; // the rest of a // or # line is a comment
        }
        // A /* or * line is a comment only if the comment is not closed before the match (/* old */ define(...) counts).
        return (bool)preg_match('~^\s*(?:/\*|\*)~', $prefix) && strpos($prefix, '*/') === false;
    }

    /**
     * True only for values that are clearly not a secret: the wp-config-sample.php placeholders, a reference to an
     * environment variable (${AUTH_KEY}) or PHP code that builds the line from a variable ("' . $key . '").
     * Real keys and salts, including ones that contain $, are never treated as placeholders.
     */
    private static function is_placeholder($value)
    {
        $v = trim((string)$value);
        if ($v === '' || stripos($v, 'put your unique phrase here') !== false || $v === 'password_here') {
            return true;
        }
        if (preg_match('/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/', $v)) {
            return true;
        }
        return (bool)preg_match('/^["\']?\s*\.\s*\$[A-Za-z_]/', $v);
    }

    /**
     * True when the file at $abs holds keys, salts or the database password. The whole file is always read and
     * checked, whatever its size and whichever piece is requested, in 1 MB chunks that overlap by 8 KB so a
     * secret on a chunk boundary is still found. For files over 4 MB the verdict is remembered for this backup
     * (keyed by path, size and modification time) so a large file is read once, not once per piece.
     */
    private static function file_has_secrets($abs, $size)
    {
        static $cache = array();
        $mtime = (int)@filemtime($abs);
        $id = sha1($abs . '|' . $size . '|' . $mtime);
        if (isset($cache[$id])) {
            return $cache[$id];
        }
        global $wpdb;
        $opt = 'gsai_ps_' . sha1(self::$jobId . '|' . $id);
        if ($size > 4194304) {
            $known = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $opt)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- per-backup scan cache row, see cleanup_nonces().
            if ($known !== null) {
                return $cache[$id] = (strpos((string)$known, 'secret') === 0);
            }
        }
        $found = false;
        $h = GSAI_FS::open($abs, 'rb');
        if (!$h) {
            return $cache[$id] = true; // cannot be checked, so it is not sent
        }
        $tail = '';
        while (!feof($h)) {
            $chunk = GSAI_FS::read($h, 1048576);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $window = $tail . $chunk;
            if (self::has_secrets($window)) {
                $found = true;
                break;
            }
            $tail = substr($window, -8192);
        }
        GSAI_FS::close($h);
        if ($size > 4194304) {
            $wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $opt, ($found ? 'secret:' : 'clean:') . time())); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- per-backup scan cache row.
        }
        return $cache[$id] = $found;
    }

    /** Built-in disposable tables skipped from every backup's database dump (prefix-agnostic — matched on the
     *  name with and without the site's table prefix). Logs, sessions and firewall traffic that plugins recreate. */
    private static function db_default_excludes()
    {
        return array(
            'actionscheduler_logs',
            'wc_sessions', 'woocommerce_sessions',
            'wfhits', 'wflogs', 'wflivetraffichuman', 'wfnotifications', 'wffilechanges', 'wfblockediplog', 'wfknownfilelist', 'wfstatus', 'wftrafficrates', 'wfcrawlers',
            'redirection_logs', 'redirection_404',
        );
    }

    /** Core tables that must never be dropped from a backup, however broad a user's exclude glob is. */
    private static function db_protected_tables()
    {
        return array(
            'users', 'usermeta', 'posts', 'postmeta', 'options', 'terms', 'termmeta', 'term_taxonomy', 'term_relationships', 'comments', 'commentmeta', 'links',
            'wc_orders', 'wc_orders_meta', 'wc_order_stats', 'wc_order_addresses', 'wc_order_operational_data', 'wc_order_product_lookup', 'wc_customer_lookup',
            'woocommerce_order_items', 'woocommerce_order_itemmeta',
        );
    }

    /** True when a table should be skipped from the database dump. Patterns are fnmatch globs matched against the
     *  table name both as-is and with the site prefix stripped, case-insensitively. Protected core tables are never
     *  excluded, so an over-broad glob (e.g. "*") can never drop users/posts/orders. */
    private static function db_table_excluded($table, array $patterns, $prefix)
    {
        $bare = ($prefix !== '' && strpos($table, $prefix) === 0) ? substr($table, strlen($prefix)) : $table;
        if (in_array(strtolower($bare), self::db_protected_tables(), true)) return false;
        foreach ($patterns as $p) {
            $p = trim((string)$p);
            if ($p === '') continue;
            if (fnmatch($p, $table, FNM_CASEFOLD) || fnmatch($p, $bare, FNM_CASEFOLD)) return true;
        }
        return false;
    }

    /**
     * When WP_CONTENT_DIR lives entirely outside ABSPATH (Flywheel, some managed hosts),
     * returns array('real' => resolved absolute path, 'name' => basename used in relative paths).
     * Returns false when the content directory is already under ABSPATH (the normal case).
     */
    private static function content_dir_outside()
    {
        static $info;
        if ($info !== null) {
            return $info;
        }
        $info = false;
        if (!defined('WP_CONTENT_DIR')) {
            return $info;
        }
        $contentReal = @realpath(WP_CONTENT_DIR);
        $rootReal = @realpath(self::root());
        // Primary: compare resolved paths when both realpath() calls succeed.
        if ($contentReal !== false && $rootReal !== false) {
            if (strpos(rtrim($contentReal, '/') . '/', rtrim($rootReal, '/') . '/') !== 0) {
                $info = array(
                    'real' => rtrim($contentReal, '/'),
                    'name' => basename(untrailingslashit(WP_CONTENT_DIR)),
                );
            }
            return $info;
        }
        // Fallback: realpath() failed (common on Flywheel/container hosts).
        // Compare the raw WP_CONTENT_DIR and ABSPATH strings instead.
        $rawContent = rtrim(str_replace('\\', '/', WP_CONTENT_DIR), '/');
        $rawRoot = rtrim(str_replace('\\', '/', self::root()), '/');
        if ($rawContent !== '' && strpos($rawContent . '/', $rawRoot . '/') !== 0) {
            // WP_CONTENT_DIR does not start with ABSPATH — it's outside.
            $real = $contentReal !== false ? rtrim($contentReal, '/') : $rawContent;
            if (is_dir($real)) {
                $info = array(
                    'real' => $real,
                    'name' => basename($rawContent),
                );
            }
        }
        return $info;
    }

    /**
     * Real filesystem roots the backup may traverse.  Beyond ABSPATH this
     * includes WP_CONTENT_DIR, which on hosts like Flywheel lives outside
     * the document root (wp-content is symlinked to /www/wp-content/).
     */
    private static function allowed_roots()
    {
        static $roots;
        if ($roots !== null) {
            return $roots;
        }
        $roots = array();
        $r = @realpath(self::root());
        if ($r !== false) {
            $roots[] = rtrim($r, '/');
        } else {
            // realpath() failed — use the raw ABSPATH (common on Flywheel/container hosts).
            $raw = rtrim(str_replace('\\', '/', self::root()), '/');
            if ($raw !== '' && is_dir($raw)) {
                $roots[] = $raw;
            }
        }
        if (defined('WP_CONTENT_DIR')) {
            $cr = @realpath(WP_CONTENT_DIR);
            if ($cr === false) {
                // realpath() failed — use raw WP_CONTENT_DIR path.
                $cr = rtrim(str_replace('\\', '/', WP_CONTENT_DIR), '/');
                if ($cr === '' || !is_dir($cr)) {
                    $cr = false;
                }
            }
            if ($cr !== false) {
                $trimmed = rtrim($cr, '/');
                if (!in_array($trimmed, $roots, true)) {
                    $roots[] = $trimmed;
                }
            }
        }
        return $roots;
    }

    /** Check whether a resolved path falls within any allowed root (including extra_roots from the job). */
    private static function is_within_allowed($real, array $extra_roots = array())
    {
        if ($real === false || $real === null || $real === '') {
            return false;
        }
        $real = rtrim($real, '/');
        foreach (self::allowed_roots() as $root) {
            if ($real === $root || strpos($real . '/', $root . '/') === 0) {
                return true;
            }
        }
        // Extra roots from the panel (admin-selected directories outside ABSPATH).
        foreach ($extra_roots as $er) {
            $erReal = (string)($er['real'] ?? '');
            if ($erReal !== '' && ($real === $erReal || strpos($real . '/', $erReal . '/') === 0)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Validates a relative path from the caller and returns its absolute path.
     * Extra roots from the job allow resolving paths outside ABSPATH that were
     * explicitly requested by the panel (e.g. WP_CONTENT_DIR on Flywheel).
     */
    private static function resolve($rel, array $extra_roots = array())
    {
        $rel = (string)$rel;
        if ($rel === '') {
            return self::root();
        }
        if ($rel[0] === '/' || strpos($rel, "\0") !== false || strpos($rel, '\\') !== false || preg_match('#(^|/)\.\.?(/|$)#', $rel)) {
            return null;
        }
        $abs = self::root() . '/' . $rel;

        // When WP_CONTENT_DIR lives outside ABSPATH (Flywheel etc.), remap
        // paths that start with the content dir name to the real location.
        $cdi = self::content_dir_outside();
        if ($cdi) {
            if ($rel === $cdi['name']) {
                $abs = $cdi['real'];
            } elseif (strpos($rel, $cdi['name'] . '/') === 0) {
                $abs = $cdi['real'] . substr($rel, strlen($cdi['name']));
            }
        }

        // Extra roots from the panel (directories outside ABSPATH selected by the admin).
        foreach ($extra_roots as $er) {
            $name = (string)($er['name'] ?? '');
            $real = (string)($er['real'] ?? '');
            if ($name === '' || $real === '') continue;
            if ($rel === $name) {
                $abs = $real;
                break;
            } elseif (strpos($rel, $name . '/') === 0) {
                $abs = $real . substr($rel, strlen($name));
                break;
            }
        }

        // When $abs is exactly a trusted root (content-dir-outside or an explicit extra root),
        // its parent directory does not need to be within an allowed root — the path is trusted
        // by configuration. Without this, Flywheel-style setups fail: /www/wp-content's parent
        // /www is not inside ABSPATH (/www/wp/) so the parent check rejects it, silently
        // skipping the entire directory tree.
        if ($cdi && rtrim($abs, '/') === rtrim($cdi['real'], '/') && is_dir($abs)) {
            return $abs;
        }
        foreach ($extra_roots as $er) {
            $erReal = (string)($er['real'] ?? '');
            if ($erReal !== '' && rtrim($abs, '/') === rtrim($erReal, '/') && is_dir($abs)) {
                return $abs;
            }
        }

        // Never follow a symlinked parent directory out of the allowed roots.
        $parent = @realpath(dirname($abs));
        if ($parent === false) {
            // realpath() failed (Flywheel etc.) — use the raw dirname and check it exists.
            $parent = dirname($abs);
            if (!is_dir($parent)) {
                return null;
            }
        }
        if (!self::is_within_allowed($parent, $extra_roots)) {
            return null;
        }
        return $abs;
    }

    private static function list_dirs(array $data, array $job, $budget)
    {
        $excludes = self::excludes($job);
        $extra_roots = (array)($job['extra_roots'] ?? array());
        $max = max(100, min(10000, (int)($data['max_entries'] ?? 3000)));
        $entries = array();
        $skipped = 0;
        $dirs = array_slice((array)($data['dirs'] ?? array()), 0, 500);
        // A live scandir()/lstat() walk of every requested directory, on every call — connector 1.8.x cached this
        // behind a persistent on-disk index (see class-gsai-index.php) to keep the listing phase from competing
        // with the actual transfer for time budget on large sites. That index kept getting flagged by clients and
        // security scanners as an unfamiliar, unrecognized folder full of JSON files, so 1.9.0 removed it and this
        // is back to exactly how every connector version before 1.8.0 did it.
        foreach ($dirs as $i => $d) {
            $rel = trim((string)($d['p'] ?? ''), '/');
            $offset = max(0, (int)($d['o'] ?? 0));
            $r = self::scan_one_dir($rel, $offset, $excludes, $max - count($entries), $budget, $extra_roots);
            $entries = array_merge($entries, $r['entries']);
            $skipped += $r['skipped'];
            if ($r['cont'] !== null || count($entries) >= $max || self::out_of_time($budget)) {
                return array('entries' => $entries, 'cont' => array('i' => $i, 'o' => $r['cont']['o'] ?? 0), 'skipped' => $skipped);
            }
        }
        return array('entries' => $entries, 'cont' => null, 'skipped' => $skipped);
    }

    /**
     * Lists one directory (or as much of it as fits in $max entries / the time budget), starting at child index
     * $offset. Factored out of list_dirs() as its own method for the same reason the rest of this file is broken
     * into small pieces: one implementation of "what counts as this directory's contents" for every caller to
     * share, rather than each one re-deriving its own notion of it.
     * @return array{entries:array,cont:?array{o:int},skipped:int}
     */
    public static function scan_one_dir($rel, $offset, array $excludes, $max, $budget, array $extra_roots = array())
    {
        $entries = array();
        $skipped = 0;
        $abs = self::resolve($rel, $extra_roots);
        if ($abs === null || ($rel !== '' && self::is_excluded($rel, $excludes))) {
            return array('entries' => $entries, 'cont' => null, 'skipped' => $skipped);
        }
        // Symlinked directory: follow only if the target is a real directory within allowed roots.
        if ($rel !== '' && is_link($abs)) {
            $target = @realpath($abs);
            if ($target === false) {
                // realpath() failed (Flywheel etc.) — check the raw path directly.
                if (!is_dir($abs)) {
                    return array('entries' => $entries, 'cont' => null, 'skipped' => $skipped);
                }
                // Use raw readlink target for the allowed-roots check.
                $linkDest = @readlink($abs);
                $target = ($linkDest !== false && $linkDest[0] === '/') ? $linkDest : dirname($abs) . '/' . $linkDest;
                $target = rtrim($target, '/');
            }
            if (!is_dir($target) || !self::is_within_allowed($target, $extra_roots)) {
                return array('entries' => $entries, 'cont' => null, 'skipped' => $skipped);
            }
        }
        $names = @scandir($abs, SCANDIR_SORT_ASCENDING);
        if ($names === false) {
            $entries[] = array('e', $rel, 0, 0, 0, 'Directory could not be read');
            return array('entries' => $entries, 'cont' => null, 'skipped' => $skipped);
        }
        $count = count($names);
        for ($k = $offset; $k < $count; $k++) {
            $name = $names[$k];
            if ($name === '.' || $name === '..') {
                continue;
            }
            if (count($entries) >= max(1, $max) || self::out_of_time($budget)) {
                return array('entries' => $entries, 'cont' => array('o' => $k), 'skipped' => $skipped);
            }
            $childRel = $rel === '' ? $name : $rel . '/' . $name;
            if (self::is_excluded($childRel, $excludes)) {
                $skipped++;
                continue;
            }
            $path = $abs . '/' . $name;
            $st = @lstat($path);
            if (!$st) {
                $entries[] = array('e', $childRel, 0, 0, 0, 'File could not be read');
                continue;
            }
            $kind = $st['mode'] & 0170000;
            if ($kind === 0120000) {
                // Symlink pointing to a directory within allowed roots → report as 'd' so the
                // panel lists its contents (handles Flywheel-style symlinked wp-content).
                $linkTarget = @realpath($path);
                if ($linkTarget === false) {
                    // realpath() failed — use raw readlink + is_dir() as fallback.
                    $rawLink = @readlink($path);
                    if ($rawLink !== false) {
                        $linkTarget = ($rawLink[0] === '/') ? $rawLink : dirname($path) . '/' . $rawLink;
                        $linkTarget = rtrim($linkTarget, '/');
                    }
                }
                if ($linkTarget !== false && is_dir($path) && self::is_within_allowed($linkTarget, $extra_roots)) {
                    $entries[] = array('d', $childRel, 0, (int)$st['mtime'], $st['mode'] & 07777);
                } else {
                    $entries[] = array('l', $childRel, 0, (int)$st['mtime'], $st['mode'] & 07777, (string)@readlink($path));
                }
            } elseif ($kind === 0040000) {
                $entries[] = array('d', $childRel, 0, (int)$st['mtime'], $st['mode'] & 07777);
            } elseif ($kind === 0100000) {
                $entries[] = array('f', $childRel, (int)$st['size'], (int)$st['mtime'], $st['mode'] & 07777);
            }
        }

        // When listing the root directory, inject directories that live outside ABSPATH:
        // 1) WP_CONTENT_DIR (auto-detected)
        // 2) Any extra_roots from the panel (admin-selected directories)
        if ($rel === '' && count($entries) < max(1, $max) && !self::out_of_time($budget)) {
            $injected = array();
            $cdi = self::content_dir_outside();
            if ($cdi && !in_array($cdi['name'], $names, true)) {
                $injected[] = array('name' => $cdi['name'], 'real' => $cdi['real']);
            }
            foreach ($extra_roots as $er) {
                $erName = (string)($er['name'] ?? '');
                $erReal = (string)($er['real'] ?? '');
                if ($erName !== '' && $erReal !== '' && !in_array($erName, $names, true)) {
                    // Avoid duplicating an already-injected entry (e.g. content_dir_outside already added it).
                    $dup = false;
                    foreach ($injected as $inj) {
                        if ($inj['name'] === $erName) { $dup = true; break; }
                    }
                    if (!$dup) $injected[] = array('name' => $erName, 'real' => $erReal);
                }
            }
            foreach ($injected as $inj) {
                if (count($entries) >= max(1, $max) || self::out_of_time($budget)) break;
                if (!self::is_excluded($inj['name'], $excludes)) {
                    $st = @stat($inj['real']);
                    if ($st && (($st['mode'] & 0170000) === 0040000)) {
                        $entries[] = array('d', $inj['name'], 0, (int)$st['mtime'], $st['mode'] & 07777);
                    }
                }
            }
        }

        return array('entries' => $entries, 'cont' => null, 'skipped' => $skipped);
    }

    private static function read_files(array $data, array $job, $budget)
    {
        $excludes = self::excludes($job);
        $extra_roots = (array)($job['extra_roots'] ?? array());
        $maxBytes = max(65536, min(self::MAX_RESPONSE, (int)($data['max_bytes'] ?? 16777216)));
        $compress = !empty($data['z']) && function_exists('gzdeflate');
        $sent = 0;
        $returned = 0;
        foreach (array_slice((array)($data['files'] ?? array()), 0, 5000) as $i => $f) {
            if ($returned > 0 && ($sent >= $maxBytes || self::out_of_time($budget))) {
                break;
            }
            $rel = (string)($f['p'] ?? '');
            $offset = max(0, (int)($f['o'] ?? 0));
            $want = max(1, min(self::MAX_SEGMENT, (int)($f['n'] ?? self::MAX_SEGMENT), $returned === 0 ? $maxBytes : self::MAX_SEGMENT));
            $abs = self::resolve($rel, $extra_roots);
            $returned++;
            if ($abs === null || $rel === '' || self::is_excluded($rel, $excludes)) {
                self::frame(array('t' => 'f', 'i' => $i, 'p' => $rel, 'err' => 'Path not allowed'));
                continue;
            }
            clearstatcache(true, $abs);
            if (is_link($abs) || !is_file($abs)) {
                self::frame(array('t' => 'f', 'i' => $i, 'p' => $rel, 'missing' => true));
                continue;
            }
            $h = GSAI_FS::open($abs, 'rb');
            if (!$h) {
                self::frame(array('t' => 'f', 'i' => $i, 'p' => $rel, 'err' => 'File could not be opened'));
                continue;
            }
            $st = fstat($h);
            $size = (int)$st['size'];
            if ($returned > 1 && $sent + min($want, max(0, $size - $offset)) > $maxBytes) {
                // Not enough room left in this response for the whole piece: let the caller ask again rather than split it.
                GSAI_FS::close($h);
                break;
            }
            $raw = '';
            if ($offset < $size && ($offset === 0 || fseek($h, $offset) === 0)) {
                while (strlen($raw) < $want && !feof($h)) {
                    $chunk = GSAI_FS::read($h, min(1048576, $want - strlen($raw)));
                    if ($chunk === false || $chunk === '') {
                        break;
                    }
                    $raw .= $chunk;
                }
            }
            GSAI_FS::close($h);
            if (self::file_has_secrets($abs, $size)) {
                // The file holds WordPress keys, salts or the database password (e.g. a renamed copy of
                // wp-config.php): nothing from it is sent.
                unset($raw);
                self::frame(array('t' => 'f', 'i' => $i, 'p' => $rel, 'err' => 'Skipped: file contains WordPress security keys'));
                continue;
            }
            $len = strlen($raw);
            $header = array('t' => 'f', 'i' => $i, 'p' => $rel, 'o' => $offset, 'raw' => $len, 'crc' => hash('crc32b', $raw), 'size' => $size, 'mtime' => (int)$st['mtime'], 'eof' => $offset + $len >= $size, 'z' => 0);
            $payload = $raw;
            if ($compress && $len >= 512 && !in_array(strtolower(pathinfo($rel, PATHINFO_EXTENSION)), self::STORE_EXT, true)) {
                $deflated = gzdeflate($raw, 1);
                if ($deflated !== false && strlen($deflated) < $len * 0.9) {
                    $payload = $deflated;
                    $header['z'] = 1;
                }
            }
            unset($raw);
            self::frame($header, $payload);
            $sent += strlen($payload);
            unset($payload);
        }
    }

    // ------------------------------------------------------------------ database

    private static function qi($name)
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    /**
     * Quotes a value for an SQL dump file, byte for byte like mysqli_real_escape_string() does for utf8/utf8mb4.
     * The dump is a file for the backup, not a query run here, so $wpdb->prepare() (which adds its own placeholder
     * escaping) does not apply.
     */
    public static function sql_quote($v)
    {
        return "'" . strtr((string)$v, array("\\" => "\\\\", "\0" => "\\0", "\n" => "\\n", "\r" => "\\r", "'" => "\\'", '"' => '\\"', "\x1a" => "\\Z")) . "'";
    }

    /** Runs a read-only export query built by db() from verified table and column names. */
    private static function rows($sql)
    {
        global $wpdb;
        // The WHERE value can be binary (a binary primary key); skip wpdb's charset re-check, which would rewrite it.
        $wpdb->check_current_query = false;
        $rows = $wpdb->get_results($sql, ARRAY_N); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- prepared by the caller with %i identifiers; uncached on purpose (backup export).
        $error = $wpdb->last_error;
        $wpdb->flush(); // drop wpdb's own copy of the rows
        if ($error !== '') {
            throw new Exception(esc_html('Export query failed: ' . $error));
        }
        return is_array($rows) ? $rows : array();
    }

    private static function db(array $data, $budget)
    {
        global $wpdb;
        $compress = !empty($data['z']) && function_exists('gzdeflate');
        $step = sanitize_key((string)($data['step'] ?? ''));
        $wpdb->query("SET SESSION sql_mode = ''"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- export reads stored values exactly as they are.
        $sql = new GSAI_Pull_Sql_Out($compress);

        if ($step === 'header') {
            $sql->write("-- Serplexa database backup\n-- Site: " . home_url('/') . "\n-- Created: " . gmdate('c') . " (UTC)\n-- Compatible with any MySQL/MariaDB database. Import with phpMyAdmin or: mysql database_name < this_file.sql\n\n"
                . "/*!40101 SET NAMES utf8mb4 */;\nSET FOREIGN_KEY_CHECKS=0;\nSET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\nSET time_zone='+00:00';\nSET UNIQUE_CHECKS=0;\n");
            $sql->flush();
            self::frame(array('t' => 'json'), wp_json_encode(array('done' => true)));
            return;
        }

        if ($step === 'footer') {
            foreach (array_slice((array)($data['views'] ?? array()), 0, 2000) as $view) {
                $view = sanitize_text_field(is_scalar($view) ? (string)$view : '');
                if ($view === '') continue;
                $qv = self::qi((string)$view);
                $row = $wpdb->get_row($wpdb->prepare('SHOW CREATE VIEW %i', (string)$view), ARRAY_N); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- backup export.
                if ($row) {
                    $def = preg_replace('/\sDEFINER=`[^`]*`@`[^`]*`/', '', $row[1]);
                    $def = preg_replace('/\sSQL SECURITY DEFINER/', '', $def);
                    $sql->write("\nDROP VIEW IF EXISTS $qv;\n$def;\n");
                }
            }
            foreach ((array)$wpdb->get_results('SHOW TRIGGERS', ARRAY_A) as $tr) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- backup export.
                $qn = self::qi($tr['Trigger']);
                $sql->write("\nDROP TRIGGER IF EXISTS $qn;\nDELIMITER ;;\nCREATE TRIGGER $qn {$tr['Timing']} {$tr['Event']} ON " . self::qi($tr['Table']) . " FOR EACH ROW {$tr['Statement']};;\nDELIMITER ;\n");
            }
            $sql->write("\nSET FOREIGN_KEY_CHECKS=1;\nSET UNIQUE_CHECKS=1;\n-- Dump completed " . gmdate('c') . "\n");
            $sql->flush();
            self::frame(array('t' => 'json'), wp_json_encode(array('done' => true)));
            return;
        }

        if ($step !== 'table') {
            throw new Exception('Unknown database step.');
        }
        $table = sanitize_text_field((string)($data['table'] ?? ''));
        $cursor = is_array($data['cursor'] ?? null) ? $data['cursor'] : array();
        $maxBytes = max(262144, min(self::MAX_RESPONSE, (int)($data['max_bytes'] ?? 8388608)));
        $qt = self::qi($table);
        $exists = $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s', DB_NAME, $table)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- backup export.
        if (!$exists) {
            $sql->write("\n-- Table $qt no longer exists\n");
            $sql->flush();
            self::frame(array('t' => 'json'), wp_json_encode(array('done' => true, 'rows' => 0, 'missing' => true)));
            return;
        }

        $cols = $wpdb->get_results($wpdb->prepare('SHOW COLUMNS FROM %i', $table), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- backup export.
        $binary = array();
        $pk = array();
        foreach ($cols as $c) {
            $binary[] = (bool)preg_match('/blob|binary|bit\(|geometry|point|linestring|polygon/i', $c['Type']);
            if ($c['Key'] === 'PRI') {
                $pk[] = $c;
            }
        }
        $names = array_column($cols, 'Field');
        // Rows that never leave this site: authentication keys and salts WordPress stores as options when they are
        // not defined in wp-config.php, logged-in session tokens, and this plugin's own connection secrets.
        // Covers multisite too: per-site options tables (wp_2_options) and the network's sitemeta table.
        $secretIdx = false;
        $bare = strpos($table, $wpdb->base_prefix) === 0 ? substr($table, strlen($wpdb->base_prefix)) : '';
        if ($bare !== '' && preg_match('/^(\d+_)?options$/', $bare)) {
            $secretIdx = array_search('option_name', $names, true);
        } elseif ($bare === 'usermeta' || $bare === 'sitemeta') {
            $secretIdx = array_search('meta_key', $names, true);
        }
        $colList = implode(', ', array_map(array(__CLASS__, 'qi'), $names));
        $colPlaceholders = implode(', ', array_fill(0, count($names), '%i'));
        if (empty($cursor['started'])) {
            $create = $wpdb->get_row($wpdb->prepare('SHOW CREATE TABLE %i', $table), ARRAY_N); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- backup export.
            $sql->write("\n-- Table $qt\nDROP TABLE IF EXISTS $qt;\n" . $create[1] . ";\n");
            $cursor = array('started' => 1, 'off' => 0, 'last' => null);
        }
        // Keyset pagination on a single-column primary key (any type), ORDER BY + OFFSET for composite keys, plain OFFSET otherwise.
        $single = count($pk) === 1 ? $pk[0]['Field'] : null;
        $singleIdx = $single !== null ? array_search($single, $names, true) : false;
        $rowsPerQuery = max(10, min(5000, (int)($data['rows'] ?? 1000)));
        $done = false;
        $total = 0;
        while (true) {
            if ($single !== null) {
                if (isset($cursor['last']) && $cursor['last'] !== null) {
                    $last = (string)base64_decode((string)$cursor['last'], true);
                    $q = $wpdb->prepare("SELECT $colPlaceholders FROM %i WHERE %i > %s ORDER BY %i LIMIT %d", array_merge($names, array($table, $single, $last, $single, $rowsPerQuery))); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $colPlaceholders is a list of %i placeholders.
                } else {
                    $q = $wpdb->prepare("SELECT $colPlaceholders FROM %i ORDER BY %i LIMIT %d", array_merge($names, array($table, $single, $rowsPerQuery))); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $colPlaceholders is a list of %i placeholders.
                }
            } else {
                $pkNames = array_column($pk, 'Field');
                $order = $pkNames ? ' ORDER BY ' . implode(', ', array_fill(0, count($pkNames), '%i')) : '';
                $q = $wpdb->prepare("SELECT $colPlaceholders FROM %i$order LIMIT %d OFFSET %d", array_merge($names, array($table), $pkNames, array($rowsPerQuery, (int)$cursor['off']))); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholder lists built above.
            }
            $result = self::rows($q);
            $rows = 0;
            $stmt = '';
            $stopped = false;
            foreach ($result as $row) {
                if ($singleIdx !== false) {
                    $cursor['last'] = base64_encode((string)$row[$singleIdx]);
                }
                if ($secretIdx !== false && self::is_secret_row((string)$row[$secretIdx])) {
                    $rows++;
                    continue;
                }
                $vals = array();
                foreach ($row as $k => $v) {
                    if ($v === null) $vals[] = 'NULL';
                    elseif ($binary[$k]) $vals[] = $v === '' ? "''" : '0x' . bin2hex($v);
                    else $vals[] = self::sql_quote($v);
                }
                $stmt .= ($stmt === '' ? "INSERT INTO $qt ($colList) VALUES\n(" : ",\n(") . implode(',', $vals) . ')';
                $rows++;
                if (strlen($stmt) > 1048576) {
                    $sql->write($stmt . ";\n");
                    $stmt = '';
                }
                if ($sql->bytes() + strlen($stmt) >= $maxBytes || self::out_of_time($budget)) {
                    $stopped = true;
                    break;
                }
            }
            unset($result);
            if ($stmt !== '') {
                $sql->write($stmt . ";\n");
            }
            $cursor['off'] += $rows;
            $total += $rows;
            if (!$stopped && $rows < $rowsPerQuery) {
                $done = true;
                break;
            }
            if ($stopped || $sql->bytes() >= $maxBytes || self::out_of_time($budget)) {
                break;
            }
        }
        $sql->flush();
        self::frame(array('t' => 'json'), wp_json_encode(array('done' => $done, 'rows' => $total, 'cursor' => $cursor)));
    }

    /**
     * True for option names / user meta keys whose values are secrets and are therefore left out of every backup.
     * WordPress stores generated keys and salts in the options table (auth_key, auth_salt, …) when they are not
     * defined in wp-config.php; a restored site simply gets fresh ones, which signs everyone out once.
     */
    public static function is_secret_row($name)
    {
        $name = strtolower($name);
        $exact = array(
            'auth_key', 'secure_auth_key', 'logged_in_key', 'nonce_key',
            'auth_salt', 'secure_auth_salt', 'logged_in_salt', 'nonce_salt',
            'secret_key', 'session_tokens', 'gsai_credentials', 'gsai_pull_jobs',
        );
        if (in_array($name, $exact, true)) {
            return true;
        }
        return strpos($name, 'gsai_pn_') === 0 || strpos($name, 'gsai_ps_') === 0 || strpos($name, 'gsai_rn_') === 0;
    }

    public static function qi_public($name)
    {
        return self::qi($name);
    }

    /** @internal used by GSAI_Pull_Sql_Out */
    public static function sql_frame($payload, $raw, $z)
    {
        self::frame(array('t' => 'sql', 'raw' => $raw, 'z' => $z ? 1 : 0), $payload);
    }
}

/** Buffers SQL text and sends it as ~1 MB frames (deflated when the caller supports it). */
class GSAI_Pull_Sql_Out
{
    private $buf = '';
    private $bytes = 0;
    private $compress;

    public function __construct($compress)
    {
        $this->compress = $compress;
    }

    public function write($text)
    {
        $this->buf .= $text;
        $this->bytes += strlen($text);
        if (strlen($this->buf) >= 1048576) {
            $this->flush();
        }
    }

    public function bytes()
    {
        return $this->bytes;
    }

    public function flush()
    {
        if ($this->buf === '') {
            return;
        }
        $raw = strlen($this->buf);
        if ($this->compress) {
            $d = gzdeflate($this->buf, 1);
            if ($d !== false && strlen($d) < $raw) {
                GSAI_Pull::sql_frame($d, $raw, true);
                $this->buf = '';
                return;
            }
        }
        GSAI_Pull::sql_frame($this->buf, $raw, false);
        $this->buf = '';
    }
}
