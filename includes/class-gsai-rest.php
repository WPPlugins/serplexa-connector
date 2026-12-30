<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Signed Serplexa -> WordPress endpoints, reachable two ways so they keep working when a security plugin,
 * firewall or "disable REST API" setting blocks unauthenticated REST requests:
 *   REST:       /?rest_route=/globesign-ai/v1/ping   and   /?rest_route=/globesign-ai/v1/remote/{op}
 *   admin-ajax: /wp-admin/admin-ajax.php?action=gsai_remote&op={op}
 * Every request must carry an HMAC-SHA256 signature made with the secret this site shared with Serplexa when an
 * administrator connected it, a timestamp within 5 minutes and a single-use nonce. Unsigned requests are refused
 * before any operation runs (in the REST permission_callback, and at the top of the admin-ajax handler).
 * The route namespace is kept from earlier versions so already-connected sites keep working.
 *
 * Every operation here reads data or manages the site's own backup session; none of them changes WordPress
 * settings, users, content, files, plugins or themes, and none of them signs anyone in.
 */
class GSAI_Rest
{
    /** Largest request body accepted from Serplexa (bytes). */
    const MAX_BODY = 1048576;

    const OPS = array('ping', 'pull_open', 'pull_close', 'activity', 'list_paths', 'malware_scan', 'malware_fetch', 'malware_detail', 'render_home', 'list_content', 'content_types', 'form_detect', 'list_form_submissions');

    public static function register()
    {
        register_rest_route('globesign-ai/v1', '/ping', array(
            'methods' => 'POST',
            'callback' => function (WP_REST_Request $r) { return GSAI_Rest::rest_dispatch('ping', $r); },
            'permission_callback' => function (WP_REST_Request $r) { return GSAI_Rest::rest_permission('ping', $r); },
        ));
        register_rest_route('globesign-ai/v1', '/remote/(?P<op>[a-z_]+)', array(
            'methods' => 'POST',
            'callback' => function (WP_REST_Request $r) { return GSAI_Rest::rest_dispatch((string)$r['op'], $r); },
            'permission_callback' => function (WP_REST_Request $r) { return GSAI_Rest::rest_permission((string)$r['op'], $r); },
        ));
    }

    public static function init_hooks()
    {
        add_action('wp_ajax_nopriv_gsai_remote', array(__CLASS__, 'ajax_dispatch'));
        add_action('wp_ajax_gsai_remote', array(__CLASS__, 'ajax_dispatch'));
    }

    private static function rest_headers(WP_REST_Request $request)
    {
        return array(
            'key' => (string)$request->get_header('x-gsai-key'), 'ts' => (string)$request->get_header('x-gsai-timestamp'),
            'nonce' => (string)$request->get_header('x-gsai-nonce'), 'sig' => (string)$request->get_header('x-gsai-signature'),
        );
    }

    /**
     * REST permission_callback: the request must be signed by Serplexa with this site's connection secret.
     * @return true|WP_Error
     */
    public static function rest_permission($op, WP_REST_Request $request)
    {
        if (!in_array($op, self::OPS, true)) {
            return new WP_Error('gsai_unknown', 'Unknown operation.', array('status' => 404));
        }
        $err = self::verify($op, self::rest_headers($request), (string)$request->get_body());
        if ($err) {
            return new WP_Error('gsai_auth', $err, array('status' => 401));
        }
        return true;
    }

    /**
     * REST callback. WordPress only calls it after rest_permission() above returned true for this same request,
     * so the signature has already been verified (and its single-use nonce consumed) at this point.
     */
    public static function rest_dispatch($op, WP_REST_Request $request)
    {
        list($code, $payload) = self::handle($op, self::rest_headers($request), (string)$request->get_body(), true);
        return new WP_REST_Response($payload, $code);
    }

    public static function ajax_dispatch()
    {
        $h = function ($name) {
            $k = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
            return isset($_SERVER[$k]) ? sanitize_text_field(wp_unslash($_SERVER[$k])) : '';
        };
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- server-to-server request authenticated by the HMAC signature checked in handle(); no browser session is involved.
        $op = isset($_GET['op']) ? sanitize_key(wp_unslash($_GET['op'])) : '';
        // The raw body is read once, capped at 1 MB, and kept byte-for-byte only so its HMAC signature can be
        // checked; handle() decodes it only after the signature is valid and then sanitises every value
        // (sanitize_body()) before any operation sees it.
        $raw = (string)file_get_contents('php://input', false, null, 0, self::MAX_BODY + 1);
        if (strlen($raw) > self::MAX_BODY) {
            wp_send_json(array('gsai' => 1, 'ok' => false, 'code' => 'gsai_too_large', 'message' => 'Request body too large.'), 413);
        }
        list($code, $payload) = self::handle($op, array('key' => $h('X-GSAI-Key'), 'ts' => $h('X-GSAI-Timestamp'), 'nonce' => $h('X-GSAI-Nonce'), 'sig' => $h('X-GSAI-Signature')), $raw);
        wp_send_json($payload, $code);
    }

    /** @return array{0:int,1:array} */
    private static function handle($op, array $h, $body, $already_verified = false)
    {
        $base = array('gsai' => 1, 'plugin_version' => GSAI_VERSION, 'edition' => 'wporg');
        if (!in_array($op, self::OPS, true)) {
            return array(404, $base + array('ok' => false, 'code' => 'gsai_unknown', 'message' => 'Unknown operation.'));
        }
        $err = $already_verified ? null : self::verify($op, $h, $body);
        if ($err) {
            return array(401, $base + array('ok' => false, 'code' => 'gsai_auth', 'message' => $err));
        }
        $data = json_decode($body, true);
        $data = is_array($data) ? self::sanitize_body($data) : array();
        function_exists('ignore_user_abort') && ignore_user_abort(true);
        if ($op === 'ping') {
            return array(200, $base + self::ping($data));
        }
        if ($op === 'activity') {
            // Serplexa fetching the activity log on demand; it acknowledges what it stored last time.
            if (!empty($data['ack'])) {
                GSAI_Activity::ack(absint($data['ack']));
            }
            return array(200, $base + array('ok' => true) + GSAI_Activity::batch(isset($data['limit']) ? (int)$data['limit'] : 200));
        }
        if ($op === 'pull_open') {
            return array(200, $base + GSAI_Pull::open($data));
        }
        if ($op === 'pull_close') {
            return array(200, $base + GSAI_Pull::close($data));
        }
        if ($op === 'list_paths') {
            return array(200, $base + self::list_paths());
        }
        if ($op === 'malware_scan') {
            return array(200, $base + GSAI_Malware::scan($data));
        }
        if ($op === 'malware_fetch') {
            return array(200, $base + GSAI_Malware::fetch($data));
        }
        if ($op === 'malware_detail') {
            return array(200, $base + GSAI_Malware::detail($data));
        }
        if ($op === 'render_home') {
            return array(200, $base + self::render_home($data));
        }
        if ($op === 'content_types') {
            return array(200, $base + array('ok' => true, 'types' => GSAI_Content::catalog()));
        }
        if ($op === 'form_detect') {
            return array(200, $base + array('ok' => true, 'plugins' => GSAI_Forms::detect()));
        }
        if ($op === 'list_form_submissions') {
            $offset = isset($data['offset']) ? (int)$data['offset'] : 0;
            $limit  = isset($data['limit']) ? (int)$data['limit'] : 100;
            $since  = isset($data['since']) && is_scalar($data['since']) ? sanitize_text_field((string)$data['since']) : null;
            return array(200, $base + array('ok' => true) + GSAI_Forms::collect($offset, $limit, $since));
        }
        if ($op === 'list_content') {
            $offset = isset($data['offset']) ? (int)$data['offset'] : 0;
            $limit  = isset($data['limit']) ? (int)$data['limit'] : 100;
            $types  = isset($data['types']) && is_array($data['types']) ? array_map('sanitize_key', array_filter($data['types'], 'is_string')) : array();
            return array(200, $base + array('ok' => true) + GSAI_Content::collect($offset, $limit, $types));
        }
        return array(404, $base + array('ok' => false, 'code' => 'gsai_unknown', 'message' => 'Unknown operation.'));
    }

    /**
     * Fetches a page of this site from the site itself and returns its HTML, so Serplexa can run the
     * on-page SEO audit even when the public URL is behind bot protection / a WAF that blocks the
     * panel's direct request (the classic "HTTP 202 challenge → audit sees no title/meta" case). The
     * request originates on the origin server (a WordPress loopback), which normally reaches the real
     * page rather than the CDN challenge. Only same-site URLs are allowed.
     */
    private static function render_home(array $data)
    {
        // Only pages of this site: the address is always rebuilt from home_url() and a sanitized path, so the
        // request can never be pointed at another host, port or scheme.
        $path = '/';
        if (isset($data['url']) && is_string($data['url'])) {
            $raw = esc_url_raw($data['url'], array('http', 'https'));
            $p = $raw !== '' ? wp_parse_url($raw, PHP_URL_PATH) : null;
            $q = $raw !== '' ? wp_parse_url($raw, PHP_URL_QUERY) : null;
            if (is_string($p) && $p !== '' && strpos($p, '..') === false) {
                $path = '/' . ltrim(sanitize_text_field($p), '/');
                if (is_string($q) && $q !== '') {
                    $path .= '?' . sanitize_text_field($q);
                }
            }
        }
        $home_path = (string)wp_parse_url(home_url('/'), PHP_URL_PATH);
        if ($home_path !== '' && $home_path !== '/' && strpos($path, rtrim($home_path, '/')) === 0) {
            $path = substr($path, strlen(rtrim($home_path, '/'))); // the path already includes the subdirectory WordPress lives in
        }
        $url = home_url($path);
        $args = array(
            'timeout'     => 20,
            'redirection' => 0, // redirects are followed below, and only when they stay on this site
            // Same rule WordPress core uses for requests a site makes to itself.
            'sslverify'   => GSAI_Client::local_ssl_verify(),
            'user-agent'  => 'Mozilla/5.0 (compatible; Serplexa-SEO/1.0; +loopback)',
            'headers'     => array('Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        );
        $site_host = (string)wp_parse_url(home_url('/'), PHP_URL_HOST);
        $resp = wp_remote_get($url, $args);
        for ($hops = 0; $hops < 3 && !is_wp_error($resp) && in_array((int)wp_remote_retrieve_response_code($resp), array(301, 302, 303, 307, 308), true); $hops++) {
            $next = esc_url_raw((string)wp_remote_retrieve_header($resp, 'location'), array('http', 'https'));
            if ($next !== '' && $next[0] === '/' && substr($next, 0, 2) !== '//') {
                // A root-relative Location is relative to the server root, not to the folder WordPress lives in.
                $next = (string)wp_parse_url(home_url('/'), PHP_URL_SCHEME) . '://' . $site_host . $next;
            }
            if ($next === '' || strcasecmp((string)wp_parse_url($next, PHP_URL_HOST), $site_host) !== 0) {
                break; // never follow a redirect to another host
            }
            $url = $next;
            $resp = wp_remote_get($url, $args);
        }
        if (is_wp_error($resp)) {
            return array('ok' => false, 'message' => $resp->get_error_message());
        }
        $code = (int)wp_remote_retrieve_response_code($resp);
        $html = (string)wp_remote_retrieve_body($resp);
        if (strlen($html) > 3145728) {
            $html = substr($html, 0, 3145728);
        }
        return array('ok' => true, 'code' => $code, 'final_url' => $url, 'html' => $html);
    }

    private static function verify($op, array $h, $body)
    {
        $creds = GSAI_Credentials::get();
        if (!$creds || empty($creds['connected'])) {
            return 'This site is not connected.';
        }
        if (!hash_equals($creds['key_id'], $h['key']) || !ctype_digit($h['ts']) || abs(time() - (int)$h['ts']) > 300 || !preg_match('/^[A-Za-z0-9_\-]{16,64}$/', $h['nonce'])) {
            return 'Authentication failed (credential, clock or nonce).';
        }
        if (!hash_equals(GSAI_Client::sign($creds['secret'], 'POST', $op, $h['ts'], $h['nonce'], $body), strtolower($h['sig']))) {
            return 'Authentication failed (signature).';
        }
        // Single-use nonce, recorded atomically: INSERT IGNORE on the options table's unique option_name succeeds
        // for exactly one of any number of concurrent copies of the same signed request.
        global $wpdb;
        $inserted = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", 'gsai_rn_' . sha1($h['nonce']), (string)time())); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- atomic replay check; no WordPress API offers insert-if-absent.
        if ($inserted !== 1) {
            return 'Replay detected.';
        }
        if (wp_rand(1, 100) === 1) {
            // Requests older than 5 minutes are refused by the timestamp check, so older nonces can go.
            $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d LIMIT 2000", $wpdb->esc_like('gsai_rn_') . '%', time() - 900)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- prefix cleanup.
        }
        return null;
    }

    private static function ping(array $data)
    {
        if (($data['request'] ?? '') === 'commands') {
            // Fast path used to start backups: fetch and run queued commands only (no full data collection).
            $r = GSAI_Sync::poll_commands();
            return is_wp_error($r) ? array('ok' => false, 'message' => $r->get_error_message()) : array('ok' => true, 'executed' => $r);
        }
        $waited = 0;
        while (get_transient('gsai_sync_lock') && $waited < 25) {
            sleep(1);
            $waited++;
        }
        $r = GSAI_Sync::run();
        return is_wp_error($r) ? array('ok' => false, 'message' => $r->get_error_message()) : array('ok' => true);
    }

    /**
     * Returns the filesystem layout so the panel can display a directory picker for backups.
     * Lists the top-level directories under ABSPATH, reports WP_CONTENT_DIR (which may live
     * outside ABSPATH on hosts like Flywheel), and exposes other key WordPress paths.
     */
    private static function list_paths()
    {
        $root = untrailingslashit(ABSPATH);
        $rootReal = @realpath($root);
        $entries = array();
        $names = @scandir($root, SCANDIR_SORT_ASCENDING);
        if ($names === false) {
            return array('ok' => false, 'message' => 'Could not read the WordPress root directory.');
        }
        foreach ($names as $name) {
            if ($name === '.' || $name === '..') continue;
            $path = $root . '/' . $name;
            $st = @lstat($path);
            if (!$st) continue;
            $kind = $st['mode'] & 0170000;
            if ($kind === 0040000) {
                $entries[] = array('name' => $name, 'type' => 'd', 'size' => 0);
            } elseif ($kind === 0120000) {
                $entries[] = array('name' => $name, 'type' => is_dir($path) ? 'd' : 'l', 'size' => 0, 'link' => (string)@readlink($path));
            } elseif ($kind === 0100000) {
                $entries[] = array('name' => $name, 'type' => 'f', 'size' => (int)$st['size']);
            }
        }

        // WordPress path constants (real paths where available).
        $contentDir = defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : $root . '/wp-content';
        $contentReal = @realpath($contentDir);
        $contentOutside = false;
        $contentName = basename(untrailingslashit($contentDir));

        // Primary: compare resolved paths when both succeed.
        if ($contentReal !== false && $rootReal !== false) {
            $contentOutside = strpos(rtrim($contentReal, '/') . '/', rtrim($rootReal, '/') . '/') !== 0;
        } else {
            // Fallback: realpath() failed (Flywheel/container hosts). Compare raw paths.
            $rawContent = rtrim(str_replace('\\', '/', $contentDir), '/');
            $rawRoot = rtrim(str_replace('\\', '/', $root), '/');
            if ($rawContent !== '' && strpos($rawContent . '/', $rawRoot . '/') !== 0) {
                $contentOutside = true;
            }
        }

        // Effective content dir path for scanning.
        $contentEffective = $contentReal ?: $contentDir;

        // When wp-content is outside ABSPATH and not already listed (no symlink either), add it.
        if ($contentOutside && is_dir($contentEffective)) {
            $found = false;
            foreach ($entries as $e) {
                if ($e['name'] === $contentName) { $found = true; break; }
            }
            if (!$found) {
                $entries[] = array('name' => $contentName, 'type' => 'd', 'size' => 0, 'outside' => true, 'real' => $contentEffective);
            }
        }

        // Scan the parent directory of ABSPATH to discover sibling directories (e.g. Flywheel
        // structure: /www/wp/ and /www/wp-content/ are siblings under /www/).
        $siblings = array();
        $parentDir = dirname($root);
        if ($parentDir !== $root && is_readable($parentDir)) {
            $parentNames = @scandir($parentDir, SCANDIR_SORT_ASCENDING);
            if ($parentNames !== false) {
                $rootBase = basename($root);
                foreach ($parentNames as $pn) {
                    if ($pn === '.' || $pn === '..' || $pn === $rootBase) continue;
                    $sibPath = $parentDir . '/' . $pn;
                    if (is_dir($sibPath)) {
                        $siblings[] = array('name' => $pn, 'type' => 'd', 'size' => 0, 'outside' => true, 'real' => $sibPath);
                    }
                }
            }
        }

        // List subdirectories of wp-content for finer control.
        $contentSubs = array();
        $scanPath = $contentEffective;
        $subNames = @scandir($scanPath, SCANDIR_SORT_ASCENDING);
        if ($subNames !== false) {
            foreach ($subNames as $name) {
                if ($name === '.' || $name === '..') continue;
                $st = @lstat($scanPath . '/' . $name);
                if ($st && (($st['mode'] & 0170000) === 0040000 || (($st['mode'] & 0170000) === 0120000 && is_dir($scanPath . '/' . $name)))) {
                    $contentSubs[] = $name;
                }
            }
        }

        $uploadInfo = wp_upload_dir(null, false);
        $uploadsDir = untrailingslashit((string)$uploadInfo['basedir']);

        return array(
            'ok' => true,
            'abspath' => $root,
            'abspath_real' => $rootReal ?: $root,
            'content_dir' => $contentDir,
            'content_real' => $contentEffective,
            'content_name' => $contentName,
            'content_outside' => $contentOutside,
            'content_subs' => $contentSubs,
            'uploads_dir' => @realpath($uploadsDir) ?: $uploadsDir,
            'plugins_dir' => @realpath(WP_PLUGIN_DIR) ?: WP_PLUGIN_DIR,
            'themes_dir' => @realpath(get_theme_root()) ?: get_theme_root(),
            'entries' => $entries,
            'siblings' => $siblings,
        );
    }

    /**
     * Sanitise a decoded request body before any operation uses it: keys become sanitize_key() strings, strings
     * lose invalid UTF-8, control characters (except tab and newline) and anything past 2,000 characters, booleans
     * and numbers keep their type, nesting is limited to 4 levels and each list to 5,000 entries. Each operation
     * then validates the fields it uses (whitelists, absint, length and count limits).
     *
     * @param array $data
     * @param int   $depth
     * @return array
     */
    public static function sanitize_body(array $data, $depth = 0)
    {
        $out = array();
        $n = 0;
        foreach ($data as $k => $v) {
            if (++$n > 5000) {
                break;
            }
            $key = is_int($k) ? $k : sanitize_key((string)$k);
            if ($key === '') {
                continue;
            }
            if (is_array($v)) {
                if ($depth < 4) {
                    $out[$key] = self::sanitize_body($v, $depth + 1);
                }
            } elseif (is_bool($v) || is_int($v) || is_float($v) || $v === null) {
                $out[$key] = $v;
            } else {
                $v = wp_check_invalid_utf8((string)$v);
                $v = preg_replace('/[\x00-\x08\x0B-\x1F\x7F]/u', '', $v);
                $out[$key] = function_exists('mb_substr') ? mb_substr($v, 0, 2000, 'UTF-8') : substr($v, 0, 2000);
            }
        }
        return $out;
    }
}
