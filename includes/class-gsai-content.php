<?php
/**
 * Serplexa — on-site content inventory.
 *
 * Lists the site's published pages and posts with their core metadata (URL, title, meta description, SEO title,
 * status, publish/modify dates, word count), read straight from WordPress and whichever SEO plugin is active
 * (Yoast, Rank Math, SEOPress, AIOSEO, Genesis) — so the panel gets the site's real configured metadata even
 * when it's rendered client-side and a raw HTML fetch would miss it.
 *
 * Two entry points, mirroring the SEO collector:
 *  - collect(offset, limit)   — one page of items, returned to the panel's inbound `list_content` REST call.
 *  - run_and_report()         — collects every item and POSTs it to the panel's `content_report` endpoint in
 *                               chunks (the outbound path, for sites whose host blocks the panel's inbound calls).
 */

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads SEO plugins' own tables for the content report; one-off reads.

class GSAI_Content
{
    const MAX_PER_CALL = 200;   // hard cap per inbound call / per outbound chunk
    const TEXT_CAP     = 400;   // meta description is capped well under this; guards against runaway values

    /**
     * The post types this site can inventory, so the panel can let an admin choose which ones to sync. Every
     * registered post type except attachments is listed — including custom types whose `public` flag is false but
     * that still have an editor UI (Elementor templates, some page-builder and plugin CPTs) — because the admin may
     * well want those inventoried. Each entry carries a human label, the count of published items, and whether the
     * type is public. Pages and posts come first, then the rest by descending count.
     * @return array<int,array{slug:string,label:string,count:int,public:bool}>
     */
    public static function catalog()
    {
        $objects = get_post_types(array(), 'objects');
        $out = array();
        foreach ($objects as $slug => $obj) {
            if ($slug === 'attachment') {
                continue;
            }
            // Skip internal WordPress bookkeeping types that are never site content.
            if (in_array($slug, array('revision', 'nav_menu_item', 'custom_css', 'customize_changeset', 'oembed_cache', 'user_request', 'wp_block', 'wp_template', 'wp_template_part', 'wp_global_styles', 'wp_navigation'), true)) {
                continue;
            }
            $counts = wp_count_posts($slug);
            $label = isset($obj->labels->name) && $obj->labels->name !== '' ? $obj->labels->name : $slug;
            $out[] = array(
                'slug'   => (string)$slug,
                'label'  => (string)$label,
                'count'  => (int)(isset($counts->publish) ? $counts->publish : 0),
                'public' => !empty($obj->public),
            );
        }
        // Pages, then posts, then remaining types by descending published count.
        usort($out, function ($a, $b) {
            $rank = function ($s) { return $s === 'page' ? 0 : ($s === 'post' ? 1 : 2); };
            $ra = $rank($a['slug']);
            $rb = $rank($b['slug']);
            if ($ra !== $rb) {
                return $ra - $rb;
            }
            if ($a['count'] !== $b['count']) {
                return $b['count'] - $a['count'];
            }
            return strcmp($a['slug'], $b['slug']);
        });
        return $out;
    }

    /**
     * Which post types to inventory. When $selected is a non-empty list of type slugs, exactly those are used
     * (validated against the types registered on this site, attachments excluded) — this is how an admin's choice
     * of types is honoured. When $selected is empty, it falls back to pages, posts and every other public custom
     * post type, so existing installs keep their previous behaviour. Pages and posts are listed first.
     * @param array $selected
     * @return array{post_type:array,post_status:array}
     */
    private static function scope($selected = array())
    {
        $selected = is_array($selected) ? array_values(array_filter(array_map('strval', $selected))) : array();
        if ($selected) {
            $registered = get_post_types(array(), 'names');
            unset($registered['attachment']);
            $types = array();
            foreach ($selected as $t) {
                if (isset($registered[$t]) && !in_array($t, $types, true)) {
                    $types[] = $t;
                }
            }
            if (!$types) {
                $types = array('page', 'post');
            }
        } else {
            $public = get_post_types(array('public' => true), 'names');
            unset($public['attachment']);
            $types = array('page', 'post');
            foreach ($public as $t) {
                if ($t !== 'page' && $t !== 'post') {
                    $types[] = $t;
                }
            }
        }
        return array(
            'post_type'   => $types,
            'post_status' => array('publish'),
        );
    }

    /**
     * One slice of the content inventory.
     * @return array{items:array,total:int,offset:int,returned:int}
     */
    public static function collect($offset = 0, $limit = 100, $selected = array())
    {
        $limit  = max(1, min(self::MAX_PER_CALL, (int)$limit));
        $offset = max(0, (int)$offset);
        $scope  = self::scope($selected);

        $q = new WP_Query(array(
            'post_type'           => $scope['post_type'],
            'post_status'         => $scope['post_status'],
            'posts_per_page'      => $limit,
            'offset'              => $offset,
            'orderby'             => 'ID',
            'order'               => 'ASC',
            'ignore_sticky_posts' => true,
            'no_found_rows'       => false,
            'suppress_filters'    => true,
            'cache_results'       => false,
        ));

        $items = array();
        foreach ($q->posts as $p) {
            // Defence in depth: never let one post's metadata/rendering fatal abort the whole inventory.
            try {
                $items[] = self::item($p);
            } catch (\Throwable $e) {
                continue;
            }
        }
        return array(
            'items'    => $items,
            'total'    => (int)$q->found_posts,
            'offset'   => $offset,
            'returned' => count($items),
        );
    }

    const OPT_JOB     = 'gsai_content_job'; // resumable outbound-report cursor
    const TICK_ITEMS  = 40;                 // items collected per chunk (one POST) — small enough for any host
    const MAX_AGE     = 10800;              // give up on a report that can't finish within 3 hours
    const MAX_CHUNKS  = 1000;               // hard safety bound (≈40,000 items)

    /**
     * Starts (or restarts) a resumable outbound content report and runs the first slice now. The rest streams to
     * the panel on a scheduled tick, so a large inventory is never collected in one request — some hosts (WP Engine
     * and other managed WordPress platforms) kill any web/cron request that runs longer than ~60s, which would
     * otherwise stop the report partway and leave the panel's list empty. @return array{status:string,output:string}
     */
    public static function start_report($selected = array())
    {
        update_option(self::OPT_JOB, array(
            'types'   => is_array($selected) ? array_values($selected) : array(),
            'offset'  => 0,
            'chunk'   => 0,
            'sent'    => 0,
            'total'   => 0,
            'started' => time(),
        ), false);

        $r = self::run_slice(8.0); // one short inline slice for immediate feedback (keeps this request light)
        // Whatever happened, if the job isn't finished make sure a tick is scheduled to carry it on.
        if (get_option(self::OPT_JOB) && !wp_next_scheduled('gsai_content_tick')) {
            wp_schedule_single_event(time() + 60, 'gsai_content_tick');
        }
        if (!empty($r['done'])) {
            return array('status' => 'completed', 'output' => 'Reported ' . (int)$r['sent'] . ' of ' . (int)$r['total'] . ' pages/posts to ' . gsai_brand('name') . '.');
        }
        return array('status' => 'completed', 'output' => 'Content report started: ' . (int)$r['sent'] . ' of ' . (int)$r['total'] . ' sent so far; the rest streams to ' . gsai_brand('name') . ' over the next few minutes.');
    }

    /** Cron handler (gsai_content_tick): processes the next slice and reschedules itself until the report is done. */
    public static function tick()
    {
        self::run_slice(20.0);
        if (get_option(self::OPT_JOB) && !wp_next_scheduled('gsai_content_tick')) {
            wp_schedule_single_event(time() + 60, 'gsai_content_tick');
        }
    }

    /**
     * Processes chunks of the active content-report job until the time budget is spent or the job finishes.
     * Progress (offset/chunk/sent) is persisted after every chunk, so a request killed by the host simply
     * resumes from the last stored offset on the next tick. @return array{done:bool,sent:int,total:int}
     */
    private static function run_slice($budget)
    {
        $job = get_option(self::OPT_JOB);
        if (!is_array($job)) return array('done' => true, 'sent' => 0, 'total' => 0);

        // Single-flight: never let two ticks collect at once.
        if (get_transient('gsai_content_lock')) return array('done' => false, 'sent' => (int)($job['sent'] ?? 0), 'total' => (int)($job['total'] ?? 0));
        set_transient('gsai_content_lock', 1, 2 * MINUTE_IN_SECONDS);

        if (function_exists('set_time_limit')) {
            @set_time_limit(60); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- one content slice per WP-Cron tick.
        }

        $selected = isset($job['types']) && is_array($job['types']) ? $job['types'] : array();
        $offset   = (int)($job['offset'] ?? 0);
        $chunkIdx = (int)($job['chunk'] ?? 0);
        $sent     = (int)($job['sent'] ?? 0);
        $total    = (int)($job['total'] ?? 0);
        $started  = (int)($job['started'] ?? time());

        // Abandon a report that has been retrying for too long rather than ticking forever.
        if (time() - $started > self::MAX_AGE) {
            delete_option(self::OPT_JOB);
            delete_transient('gsai_content_lock');
            return array('done' => true, 'sent' => $sent, 'total' => $total);
        }

        $deadline = microtime(true) + max(4.0, (float)$budget);
        try {
            do {
                $batch = self::collect($offset, self::TICK_ITEMS, $selected);
                $total = $batch['total'];
                $final = ($batch['returned'] === 0 || ($offset + $batch['returned']) >= $total) ? 1 : 0;

                $payload = array(
                    'items'  => $batch['items'],
                    'total'  => $total,
                    'offset' => $offset,
                    'chunk'  => $chunkIdx,
                    'final'  => $final,
                );
                // Send the full type catalog once (with the first chunk) so the panel can offer type selection even
                // for sites whose host blocks the panel's inbound calls.
                if ($chunkIdx === 0) $payload['catalog'] = self::catalog();

                $resp = GSAI_Client::request('content_report', $payload);
                if (is_wp_error($resp)) {
                    // Keep the cursor where it is so the next tick retries this same chunk.
                    self::save_job($selected, $offset, $chunkIdx, $sent, $total, $started);
                    return array('done' => false, 'sent' => $sent, 'total' => $total, 'error' => $resp->get_error_message());
                }

                $sent   += $batch['returned'];
                $offset += $batch['returned'];
                $chunkIdx++;

                if ($final) {
                    delete_option(self::OPT_JOB);
                    return array('done' => true, 'sent' => $sent, 'total' => $total);
                }
                // Persist progress each chunk so a killed request resumes cleanly.
                self::save_job($selected, $offset, $chunkIdx, $sent, $total, $started);
            } while (microtime(true) < $deadline && $chunkIdx < self::MAX_CHUNKS);
        } finally {
            delete_transient('gsai_content_lock');
        }

        if ($chunkIdx >= self::MAX_CHUNKS) {
            delete_option(self::OPT_JOB);
            return array('done' => true, 'sent' => $sent, 'total' => $total);
        }
        return array('done' => false, 'sent' => $sent, 'total' => $total);
    }

    private static function save_job($selected, $offset, $chunkIdx, $sent, $total, $started)
    {
        update_option(self::OPT_JOB, array(
            'types'   => $selected,
            'offset'  => (int)$offset,
            'chunk'   => (int)$chunkIdx,
            'sent'    => (int)$sent,
            'total'   => (int)$total,
            'started' => (int)$started,
        ), false);
    }

    /**
     * Backwards-compatible entry point. Older callers expected a synchronous full report; it now starts the
     * resumable background report instead so no single request risks the host's time limit.
     * @return array{status:string,output:string}
     */
    public static function run_and_report($selected = array())
    {
        return self::start_report($selected);
    }

    /** Builds one content item's metadata row. */
    private static function item($p)
    {
        $id = (int)$p->ID;
        $text = wp_strip_all_tags(strip_shortcodes((string)$p->post_content));
        $wordCount = (int)str_word_count($text);
        // WooCommerce products (and other types) often carry their copy in the short description
        // rather than the main content; fall back to the excerpt so those don't show as "0 words".
        if ($wordCount === 0) {
            $ex = wp_strip_all_tags(strip_shortcodes((string)$p->post_excerpt));
            if ($ex !== '') {
                $wordCount = (int)str_word_count($ex);
            }
        }
        $headings = self::headings($p);
        return array(
            'wp_id'           => $id,
            'type'            => (string)$p->post_type,
            'status'          => (string)$p->post_status,
            'url'             => (string)get_permalink($id),
            'title'           => self::clip(html_entity_decode((string)get_the_title($id), ENT_QUOTES), 255),
            'meta_description'=> self::clip(self::meta_desc($id, $p), self::TEXT_CAP),
            'seo_title'       => self::clip(self::seo_title($id), 255),
            'word_count'      => $wordCount,
            'h1'              => self::clip($headings['h1'], 255),
            'h1_count'        => $headings['h1_count'],
            'h2_count'        => $headings['h2_count'],
            'h1_source'       => $headings['h1_source'],
            'published_at'    => (string)get_post_time('Y-m-d H:i:s', true, $p),
            'modified_at'     => (string)get_post_modified_time('Y-m-d H:i:s', true, $p),
        );
    }

    /**
     * Extracts on-page headings for a post: the first H1's text, plus how many H1 and H2 tags it contains.
     * Gutenberg blocks and shortcodes are rendered first. Elementor keeps its content outside post_content,
     * so Elementor headings are read from its stored data (_elementor_data).
     *
     * Fallback: when neither the post content nor a page builder yields an H1, the theme's single-view
     * template still renders one — the post title (WooCommerce product titles, posts and pages all output
     * the title in an <h1>). So for any type with a public single view we report the title as the H1 rather
     * than "No H1", which is what the live page actually shows. h1_source records where the H1 came from
     * ('content', 'elementor', 'title', or '' when there is genuinely none).
     */
    private static function headings($p)
    {
        $h1 = '';
        $h1c = 0;
        $h2c = 0;
        $source = '';

        // Render blocks/shortcodes to count headings — but a third-party block or shortcode callback can
        // THROW when run outside a normal front-end page load (e.g. a page-builder shortcode like WPBakery's
        // [vc_*] that calls into the active theme). An uncaught throw here would 500 the whole request (and,
        // when this runs from a queued list_content command during a ping, take down every connector check-in).
        // Contain it: on any error fall back to the raw content with shortcodes stripped, so one post can never
        // crash the content sync.
        $raw = (string)$p->post_content;
        $html = $raw;
        try {
            if (function_exists('do_blocks')) $html = do_blocks($html);
            $html = do_shortcode($html);
        } catch (\Throwable $e) {
            $html = strip_shortcodes($raw);
        }
        self::count_headings_html($html, $h1, $h1c, $h2c);
        if ($h1c > 0) $source = 'content';

        // Elementor: headings live in _elementor_data (JSON), not in post_content. Best-effort — never fatal.
        try {
            if (stripos((string)get_post_meta($p->ID, '_elementor_edit_mode', true), 'builder') !== false
                || get_post_meta($p->ID, '_elementor_data', true)) {
                $before = $h1c;
                self::elementor_headings($p, $h1, $h1c, $h2c);
                if ($source === '' && $h1c > $before) $source = 'elementor';
            }
        } catch (\Throwable $e) {
            // ignore — heading parsing is best-effort
        }

        // Theme single-template fallback: the post title is rendered as the page's <h1>.
        if ($h1c === 0 && (!function_exists('is_post_type_viewable') || is_post_type_viewable($p->post_type))) {
            $title = trim(wp_strip_all_tags((string)get_the_title($p->ID)));
            if ($title !== '') {
                $h1 = html_entity_decode($title, ENT_QUOTES);
                $h1c = 1;
                $source = 'title';
            }
        }

        return array('h1' => $h1, 'h1_count' => $h1c, 'h2_count' => $h2c, 'h1_source' => $source);
    }

    /** Counts <h1>/<h2> tags in an HTML string, accumulating into the passed-by-reference totals. */
    private static function count_headings_html($html, &$h1, &$h1c, &$h2c)
    {
        if (preg_match_all('/<h([12])\b[^>]*>(.*?)<\/h\1>/is', (string)$html, $m, PREG_SET_ORDER)) {
            foreach ($m as $row) {
                if ($row[1] === '1') {
                    $h1c++;
                    $txt = trim(wp_strip_all_tags($row[2]));
                    if ($h1 === '' && $txt !== '') $h1 = html_entity_decode($txt, ENT_QUOTES);
                } else {
                    $h2c++;
                }
            }
        }
    }

    /** Reads headings from Elementor's stored data (JSON in _elementor_data). */
    private static function elementor_headings($p, &$h1, &$h1c, &$h2c)
    {
        $data = get_post_meta($p->ID, '_elementor_data', true);
        if (!$data || !is_string($data)) return;
        $tree = json_decode($data, true);
        if (!is_array($tree)) return;
        self::walk_elementor($tree, $p, $h1, $h1c, $h2c);
    }

    /** Recursively walks Elementor elements, counting heading / title widgets as H1/H2. */
    private static function walk_elementor($els, $p, &$h1, &$h1c, &$h2c)
    {
        foreach ((array)$els as $el) {
            if (!is_array($el)) continue;
            $wt = isset($el['widgetType']) ? (string)$el['widgetType'] : '';
            $settings = isset($el['settings']) && is_array($el['settings']) ? $el['settings'] : array();
            if ($wt !== '' && (strpos($wt, 'heading') !== false || strpos($wt, 'page-title') !== false || strpos($wt, 'post-title') !== false)) {
                $size = isset($settings['header_size']) ? strtolower((string)$settings['header_size']) : '';
                $isTitle = (strpos($wt, 'title') !== false);
                if ($size === '') $size = $isTitle ? 'h1' : 'h2';   // sensible defaults
                $title = isset($settings['title']) ? trim(wp_strip_all_tags((string)$settings['title'])) : '';
                if ($title === '' && $isTitle) $title = trim(wp_strip_all_tags((string)get_the_title($p->ID)));
                if ($size === 'h1') {
                    $h1c++;
                    if ($h1 === '' && $title !== '') $h1 = html_entity_decode($title, ENT_QUOTES);
                } elseif ($size === 'h2') {
                    $h2c++;
                }
            }
            if (!empty($el['elements'])) self::walk_elementor($el['elements'], $p, $h1, $h1c, $h2c);
        }
    }

    /** Reads the configured meta description from the active SEO plugin, falling back to the excerpt. */
    private static function meta_desc($id, $p)
    {
        $keys = array(
            '_yoast_wpseo_metadesc',   // Yoast SEO
            'rank_math_description',   // Rank Math
            '_seopress_titles_desc',   // SEOPress
            '_aioseo_description',      // All in One SEO (legacy)
            '_genesis_description',     // Genesis / StudioPress
        );
        foreach ($keys as $k) {
            $v = get_post_meta($id, $k, true);
            if (is_string($v) && trim($v) !== '') {
                return self::render_vars($v, $p);
            }
        }
        $v = self::aioseo_v4($id, 'description');
        if ($v !== '') {
            return $v;
        }
        $ex = has_excerpt($id) ? get_the_excerpt($id) : '';
        return $ex ? wp_strip_all_tags($ex) : '';
    }

    /** Reads the configured SEO title from the active SEO plugin (blank if none). */
    private static function seo_title($id)
    {
        $keys = array('_yoast_wpseo_title', 'rank_math_title', '_seopress_titles_title', '_aioseo_title', '_genesis_title');
        foreach ($keys as $k) {
            $v = get_post_meta($id, $k, true);
            if (is_string($v) && trim($v) !== '') {
                return self::render_vars($v, get_post($id));
            }
        }
        $v = self::aioseo_v4($id, 'title');
        return $v !== '' ? $v : '';
    }

    /** All in One SEO v4 stores meta in its own table; read it defensively. */
    private static function aioseo_v4($id, $field)
    {
        global $wpdb;
        static $has = null;
        $table = $wpdb->prefix . 'aioseo_posts';
        if ($has === null) {
            $has = ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table);
        }
        if (!$has) {
            return '';
        }
        $col = ($field === 'title') ? 'title' : 'description';
        $v = $wpdb->get_var($wpdb->prepare('SELECT %i FROM %i WHERE post_id = %d LIMIT 1', $col, $table, $id)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- reads All in One SEO's own table.
        return is_string($v) ? trim($v) : '';
    }

    /** Renders SEO-plugin template variables (%%excerpt%%, {{title}}, etc.) when the plugin exposes a renderer. */
    private static function render_vars($value, $post)
    {
        if (strpos($value, '%%') === false && strpos($value, '%') === false && strpos($value, '{{') === false) {
            return trim(wp_strip_all_tags($value));
        }
        // Yoast
        if (class_exists('WPSEO_Replace_Vars')) {
            $rv = new WPSEO_Replace_Vars();
            $value = $rv->replace($value, $post);
        } elseif (class_exists('\\RankMath\\Helper') && method_exists('\\RankMath\\Helper', 'replace_vars')) {
            $value = \RankMath\Helper::replace_vars($value, $post);
        } else {
            // Unknown templating engine — drop the leftover placeholders rather than showing raw tokens.
            $value = preg_replace('/%%[^%]+%%|\{\{[^}]+\}\}/', '', $value);
        }
        return trim(wp_strip_all_tags($value));
    }

    private static function clip($s, $max)
    {
        $s = trim((string)$s);
        return function_exists('mb_substr') ? mb_substr($s, 0, $max) : substr($s, 0, $max);
    }
}
