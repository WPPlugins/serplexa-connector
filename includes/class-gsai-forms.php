<?php
/**
 * Serplexa — form submissions collector.
 *
 * Reads entries from whichever form plugin(s) are active on the site and normalises them into one shape so the panel
 * can list them (for staff) and summarise them (for clients / reports). Runs ON the site, so it has full DB/WP access.
 *
 * Supported today (each reader is defensive and simply skips when its plugin/storage is absent):
 *   - Gravity Forms            (GFAPI)
 *   - Contact Form 7           (needs a store: Flamingo CPT, or the CFDB7 table — CF7 alone only emails)
 *   - Elementor Pro Forms      (e_submissions tables, when "Form Submissions" is enabled)
 *   - WPForms                  (Pro only; the entries table)
 *   - Ninja Forms              (nf_sub submissions)
 *   - Fluent Forms             (fluentform_submissions)
 *   - Formidable Forms         (frm_items)
 *
 * Two entry points, mirroring the content collector:
 *   - collect(offset, limit, since) — a page of normalised submissions for the panel's inbound REST call.
 *   - run_and_report(since)         — collects everything and POSTs it to the panel in chunks (outbound path).
 * detect() returns the catalog of form plugins/forms found on the site so the panel can show what is available.
 */

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads submissions from form plugins' own tables (no WordPress API exists for them); results are sent once, so caching does not apply.

class GSAI_Forms
{
    const MAX_PER_CALL = 200;    // hard cap per inbound call / per outbound chunk
    const MAX_ENTRIES  = 5000;   // hard cap on how many submissions one collection will gather
    const VALUE_CAP    = 2000;   // per-field value length cap
    const FIELD_CAP    = 60;     // max fields kept per submission

    /** Field labels whose values must never leave the site verbatim. */
    private static function is_sensitive($label)
    {
        return (bool)preg_match('/pass\s*word|\bpwd\b|card\s*number|\bcvv\b|\bcvc\b|\bssn\b|social\s*security|routing\s*number|account\s*number/i', (string)$label);
    }

    // ------------------------------------------------------------------ catalog

    /**
     * Which form plugins (and their forms) exist on this site, so the panel can show what can be captured.
     * @return array<int,array{plugin:string,label:string,storage:bool,note:string,forms:array}>
     */
    public static function detect()
    {
        $out = array();
        foreach (self::readers() as $key => $r) {
            $info = call_user_func($r['detect']);
            if ($info === null) {
                continue; // plugin not active at all
            }
            $out[] = array(
                'plugin'  => $key,
                'label'   => $r['label'],
                'storage' => !empty($info['storage']),
                'note'    => isset($info['note']) ? (string)$info['note'] : '',
                'forms'   => isset($info['forms']) ? array_values($info['forms']) : array(),
            );
        }
        return $out;
    }

    // ------------------------------------------------------------------ collection

    /**
     * One slice of the site's form submissions (newest first), across all active plugins.
     * @return array{items:array,total:int,offset:int,returned:int}
     */
    public static function collect($offset = 0, $limit = 100, $since = null)
    {
        $limit  = max(1, min(self::MAX_PER_CALL, (int)$limit));
        $offset = max(0, (int)$offset);
        $all    = self::gather($since);
        // Newest first, stable.
        usort($all, function ($a, $b) {
            $ta = (string)($a['submitted_at'] ?? '');
            $tb = (string)($b['submitted_at'] ?? '');
            if ($ta === $tb) {
                return strcmp((string)($b['entry_key'] ?? ''), (string)($a['entry_key'] ?? ''));
            }
            return strcmp($tb, $ta);
        });
        $slice = array_slice($all, $offset, $limit);
        return array(
            'items'    => $slice,
            'total'    => count($all),
            'offset'   => $offset,
            'returned' => count($slice),
        );
    }

    /** Collects everything and POSTs it to the panel in chunks. @return array{status:string,output:string} */
    public static function run_and_report($since = null)
    {
        if (function_exists('set_time_limit')) {
            @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- collecting many form entries in WP-Cron or a signed request.
        }
        $all = self::gather($since);
        usort($all, function ($a, $b) {
            return strcmp((string)($b['submitted_at'] ?? ''), (string)($a['submitted_at'] ?? ''));
        });
        $total = count($all);
        $sent  = 0;
        $chunkIdx = 0;
        $chunks = $total ? array_chunk($all, self::MAX_PER_CALL) : array(array());
        foreach ($chunks as $i => $chunk) {
            $payload = array(
                'items' => $chunk,
                'total' => $total,
                'chunk' => $chunkIdx,
                'final' => ($i === count($chunks) - 1) ? 1 : 0,
            );
            if ($chunkIdx === 0) {
                $payload['catalog'] = self::detect();
            }
            $resp = GSAI_Client::request('form_report', $payload);
            if (is_wp_error($resp)) {
                return array('status' => 'failed', 'output' => 'Reporting form submissions to ' . gsai_brand('name') . ' failed at chunk ' . $chunkIdx . ': ' . $resp->get_error_message());
            }
            $sent += count($chunk);
            $chunkIdx++;
            if ($chunkIdx >= 200) {
                break;
            }
        }
        return array('status' => 'completed', 'output' => 'Reported ' . $sent . ' of ' . $total . ' form submissions to ' . gsai_brand('name') . '.');
    }

    /** Runs every active reader and returns the merged, normalised list (bounded by MAX_ENTRIES). */
    private static function gather($since)
    {
        $sinceTs = self::since_ts($since);
        $out = array();
        foreach (self::readers() as $key => $r) {
            if (count($out) >= self::MAX_ENTRIES) {
                break;
            }
            $budget = self::MAX_ENTRIES - count($out);
            $rows = call_user_func($r['collect'], $sinceTs, $budget);
            if (is_array($rows)) {
                foreach ($rows as $row) {
                    $out[] = self::normalise($key, $row);
                }
            }
        }
        return $out;
    }

    /** Normalises one reader row into the wire shape, applying caps and redaction. */
    private static function normalise($plugin, $row)
    {
        $fields = array();
        $n = 0;
        foreach ((array)(isset($row['fields']) ? $row['fields'] : array()) as $label => $value) {
            if ($n >= self::FIELD_CAP) {
                break;
            }
            $label = self::clip((string)$label, 120);
            if ($label === '') {
                continue;
            }
            $flat = self::flatten($value);
            if (self::is_sensitive($label)) {
                $flat = '[redacted]';
            }
            $fields[$label] = self::clip($flat, self::VALUE_CAP);
            $n++;
        }
        return array(
            'plugin'       => (string)$plugin,
            'form_key'     => self::clip((string)(isset($row['form_key']) ? $row['form_key'] : ''), 191),
            'form_title'   => self::clip((string)(isset($row['form_title']) ? $row['form_title'] : ''), 255),
            'entry_key'    => self::clip((string)(isset($row['entry_key']) ? $row['entry_key'] : ''), 191),
            'submitted_at' => (string)(isset($row['submitted_at']) ? $row['submitted_at'] : ''),
            'source_url'   => self::clip((string)(isset($row['source_url']) ? $row['source_url'] : ''), 500),
            'fields'       => $fields,
        );
    }

    // ------------------------------------------------------------------ readers registry

    /** Registry of readers: each has a label, a detect() and a collect($sinceTs,$budget). */
    private static function readers()
    {
        return array(
            'gravity'    => array('label' => 'Gravity Forms',    'detect' => array(__CLASS__, 'gf_detect'),   'collect' => array(__CLASS__, 'gf_collect')),
            'wpforms'    => array('label' => 'WPForms',          'detect' => array(__CLASS__, 'wpf_detect'),  'collect' => array(__CLASS__, 'wpf_collect')),
            'cf7'        => array('label' => 'Contact Form 7',   'detect' => array(__CLASS__, 'cf7_detect'),  'collect' => array(__CLASS__, 'cf7_collect')),
            'elementor'  => array('label' => 'Elementor Forms',  'detect' => array(__CLASS__, 'el_detect'),   'collect' => array(__CLASS__, 'el_collect')),
            'ninja'      => array('label' => 'Ninja Forms',      'detect' => array(__CLASS__, 'nf_detect'),   'collect' => array(__CLASS__, 'nf_collect')),
            'fluent'     => array('label' => 'Fluent Forms',     'detect' => array(__CLASS__, 'ff_detect'),   'collect' => array(__CLASS__, 'ff_collect')),
            'formidable' => array('label' => 'Formidable Forms', 'detect' => array(__CLASS__, 'frm_detect'),  'collect' => array(__CLASS__, 'frm_collect')),
        );
    }

    // ------------------------------------------------------------------ Gravity Forms

    public static function gf_detect()
    {
        if (!class_exists('GFAPI')) {
            return null;
        }
        $forms = array();
        foreach (GFAPI::get_forms() as $f) {
            $forms[] = array('id' => (string)$f['id'], 'title' => (string)$f['title'], 'count' => isset($f['entry_count']) ? (int)$f['entry_count'] : null);
        }
        return array('storage' => true, 'forms' => $forms);
    }

    public static function gf_collect($sinceTs, $budget)
    {
        if (!class_exists('GFAPI')) {
            return array();
        }
        $out = array();
        $search = array();
        if ($sinceTs) {
            $search['start_date'] = gmdate('Y-m-d H:i:s', $sinceTs);
        }
        foreach (GFAPI::get_forms() as $form) {
            if (count($out) >= $budget) {
                break;
            }
            $labels = array();
            foreach ((array)$form['fields'] as $fld) {
                $type = isset($fld->type) ? $fld->type : '';
                if (in_array($type, array('html', 'section', 'page', 'captcha'), true)) {
                    continue;
                }
                $labels[(string)$fld->id] = isset($fld->label) ? (string)$fld->label : ('Field ' . $fld->id);
            }
            $paging = array('offset' => 0, 'page_size' => min(200, $budget - count($out)));
            $entries = GFAPI::get_entries((int)$form['id'], $search, array('key' => 'date_created', 'direction' => 'DESC'), $paging);
            if (is_wp_error($entries)) {
                continue;
            }
            foreach ($entries as $e) {
                $fields = array();
                foreach ($labels as $fid => $label) {
                    // Gravity stores multi-input fields as "id.subid"; collect any matching keys.
                    $val = isset($e[$fid]) ? $e[$fid] : '';
                    if ($val === '' ) {
                        $parts = array();
                        foreach ($e as $k => $v) {
                            if (strpos((string)$k, $fid . '.') === 0 && $v !== '') {
                                $parts[] = $v;
                            }
                        }
                        if ($parts) {
                            $val = implode(' ', $parts);
                        }
                    }
                    if ($val !== '' && $val !== null) {
                        $fields[$label] = $val;
                    }
                }
                $out[] = array(
                    'form_key'     => (string)$form['id'],
                    'form_title'   => (string)$form['title'],
                    'entry_key'    => (string)$e['id'],
                    'submitted_at' => (string)$e['date_created'], // GF stores UTC
                    'source_url'   => isset($e['source_url']) ? (string)$e['source_url'] : '',
                    'fields'       => $fields,
                );
                if (count($out) >= $budget) {
                    break;
                }
            }
        }
        return $out;
    }

    // ------------------------------------------------------------------ WPForms (Pro)

    public static function wpf_detect()
    {
        if (!function_exists('wpforms')) {
            return null;
        }
        global $wpdb;
        $table = $wpdb->prefix . 'wpforms_entries';
        if (!self::table_exists($table)) {
            return array('storage' => false, 'note' => 'WPForms Lite does not store entries — WPForms Pro is required to capture submissions.', 'forms' => array());
        }
        $forms = array();
        foreach (get_posts(array('post_type' => 'wpforms', 'post_status' => 'publish', 'numberposts' => 200)) as $p) {
            $forms[] = array('id' => (string)$p->ID, 'title' => (string)$p->post_title);
        }
        return array('storage' => true, 'forms' => $forms);
    }

    public static function wpf_collect($sinceTs, $budget)
    {
        global $wpdb;
        $table = $wpdb->prefix . 'wpforms_entries';
        if (!function_exists('wpforms') || !self::table_exists($table)) {
            return array();
        }
        $where = '1=1';
        $args = array();
        if ($sinceTs) {
            $where .= ' AND date >= %s';
            $args[] = gmdate('Y-m-d H:i:s', $sinceTs);
        }
        $limit = (int)min(self::MAX_ENTRIES, $budget);
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders are passed as one array; $where is built only from fixed conditions with placeholders; read-only query on the form plugin's own table.
        $rows = $wpdb->get_results($wpdb->prepare("SELECT entry_id, form_id, fields, date, ip_address FROM %i WHERE {$where} ORDER BY entry_id DESC LIMIT %d", array_merge(array($table), $args, array($limit))));
        $out = array();
        foreach ((array)$rows as $r) {
            $fields = array();
            $decoded = json_decode((string)$r->fields, true);
            if (is_array($decoded)) {
                foreach ($decoded as $f) {
                    $label = isset($f['name']) && $f['name'] !== '' ? $f['name'] : (isset($f['id']) ? ('Field ' . $f['id']) : 'Field');
                    $val = isset($f['value']) ? $f['value'] : '';
                    if ($val !== '' && $val !== null) {
                        $fields[$label] = $val;
                    }
                }
            }
            $out[] = array(
                'form_key'     => (string)$r->form_id,
                'form_title'   => (string)get_the_title((int)$r->form_id),
                'entry_key'    => (string)$r->entry_id,
                'submitted_at' => (string)$r->date,
                'source_url'   => '',
                'fields'       => $fields,
            );
        }
        return $out;
    }

    // ------------------------------------------------------------------ Contact Form 7 (Flamingo or CFDB7)

    public static function cf7_detect()
    {
        if (!defined('WPCF7_VERSION') && !class_exists('WPCF7')) {
            return null;
        }
        global $wpdb;
        $hasFlamingo = post_type_exists('flamingo_inbound');
        $cfdb = $wpdb->prefix . 'db7_forms';
        $hasCfdb = self::table_exists($cfdb);
        if (!$hasFlamingo && !$hasCfdb) {
            return array('storage' => false, 'note' => 'Contact Form 7 only emails submissions. Install Flamingo (free) or Contact Form CFDB7 to store them so ' . gsai_brand('name') . ' can capture them.', 'forms' => array());
        }
        return array('storage' => true, 'note' => $hasFlamingo ? 'Stored via Flamingo.' : 'Stored via CFDB7.', 'forms' => array());
    }

    public static function cf7_collect($sinceTs, $budget)
    {
        if (!defined('WPCF7_VERSION') && !class_exists('WPCF7')) {
            return array();
        }
        $out = array();
        // Flamingo first.
        if (post_type_exists('flamingo_inbound')) {
            $qa = array(
                'post_type'      => 'flamingo_inbound',
                'post_status'    => 'any',
                'posts_per_page' => (int)min(self::MAX_ENTRIES, $budget),
                'orderby'        => 'date',
                'order'          => 'DESC',
                'no_found_rows'  => true,
                'suppress_filters' => true,
            );
            if ($sinceTs) {
                $qa['date_query'] = array(array('after' => gmdate('Y-m-d H:i:s', $sinceTs), 'column' => 'post_date_gmt'));
            }
            $q = new WP_Query($qa);
            foreach ($q->posts as $p) {
                $fields = array();
                foreach (get_post_meta($p->ID) as $mk => $mv) {
                    if (strpos((string)$mk, '_field_') === 0) {
                        $label = substr((string)$mk, 7);
                        $val = is_array($mv) ? reset($mv) : $mv;
                        if ($val !== '' && $val !== null) {
                            $fields[$label] = maybe_unserialize($val);
                        }
                    }
                }
                $meta = get_post_meta($p->ID, '_meta', true);
                $url = is_array($meta) && isset($meta['url']) ? (string)$meta['url'] : '';
                $terms = get_the_terms($p->ID, 'flamingo_inbound_channel');
                $title = (is_array($terms) && $terms) ? (string)$terms[0]->name : (string)get_post_meta($p->ID, '_subject', true);
                $out[] = array(
                    'form_key'     => (is_array($terms) && $terms) ? (string)$terms[0]->slug : 'cf7',
                    'form_title'   => $title !== '' ? $title : 'Contact Form 7',
                    'entry_key'    => (string)$p->ID,
                    'submitted_at' => (string)$p->post_date_gmt,
                    'source_url'   => $url,
                    'fields'       => $fields,
                );
                if (count($out) >= $budget) {
                    return $out;
                }
            }
            return $out;
        }
        // CFDB7 fallback.
        global $wpdb;
        $table = $wpdb->prefix . 'db7_forms';
        if (self::table_exists($table)) {
            $where = '1=1';
            $args = array();
            if ($sinceTs) {
                $where .= ' AND form_date >= %s';
                $args[] = gmdate('Y-m-d H:i:s', $sinceTs);
            }
            $limit = (int)min(self::MAX_ENTRIES, $budget);
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders are passed as one array; $where is built only from fixed conditions with placeholders; read-only query on the form plugin's own table.
            $rows = $wpdb->get_results($wpdb->prepare("SELECT form_id, form_post_id, form_value, form_date FROM %i WHERE {$where} ORDER BY form_id DESC LIMIT %d", array_merge(array($table), $args, array($limit))));
            foreach ((array)$rows as $r) {
                $fields = array();
                $decoded = maybe_unserialize($r->form_value);
                if (is_array($decoded)) {
                    foreach ($decoded as $k => $v) {
                        if (strpos((string)$k, 'cfdb7_') === 0 || $k === 'file-') {
                            continue;
                        }
                        if ($v !== '' && $v !== null) {
                            $fields[(string)$k] = $v;
                        }
                    }
                }
                $out[] = array(
                    'form_key'     => (string)$r->form_post_id,
                    'form_title'   => (string)get_the_title((int)$r->form_post_id) ?: 'Contact Form 7',
                    'entry_key'    => (string)$r->form_id,
                    'submitted_at' => (string)$r->form_date,
                    'source_url'   => '',
                    'fields'       => $fields,
                );
            }
        }
        return $out;
    }

    // ------------------------------------------------------------------ Elementor Pro Forms

    public static function el_detect()
    {
        if (!defined('ELEMENTOR_PRO_VERSION') && !did_action('elementor_pro/init') && !class_exists('ElementorPro\\Plugin')) {
            return null;
        }
        global $wpdb;
        $table = $wpdb->prefix . 'e_submissions';
        if (!self::table_exists($table)) {
            return array('storage' => false, 'note' => 'Turn on Elementor → Submissions (Form Submissions) so entries are stored in the database.', 'forms' => array());
        }
        return array('storage' => true, 'forms' => array());
    }

    public static function el_collect($sinceTs, $budget)
    {
        global $wpdb;
        $sub = $wpdb->prefix . 'e_submissions';
        $val = $wpdb->prefix . 'e_submissions_values';
        if (!self::table_exists($sub) || !self::table_exists($val)) {
            return array();
        }
        $where = "status <> 'draft'";
        $args = array();
        if ($sinceTs) {
            $where .= ' AND created_at >= %s';
            $args[] = gmdate('Y-m-d H:i:s', $sinceTs);
        }
        $limit = (int)min(self::MAX_ENTRIES, $budget);
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders are passed as one array; $where is built only from fixed conditions with placeholders; read-only query on the form plugin's own table.
        $rows = $wpdb->get_results($wpdb->prepare("SELECT id, form_name, referer, created_at, post_id, element_id FROM %i WHERE {$where} ORDER BY id DESC LIMIT %d", array_merge(array($sub), $args, array($limit))));
        $out = array();
        foreach ((array)$rows as $r) {
            $vals = $wpdb->get_results($wpdb->prepare('SELECT `key`, `value` FROM %i WHERE submission_id = %d', $val, (int)$r->id));
            $fields = array();
            foreach ((array)$vals as $v) {
                if ($v->value !== '' && $v->value !== null) {
                    $fields[(string)$v->key] = $v->value;
                }
            }
            $out[] = array(
                'form_key'     => (string)($r->element_id ?: $r->post_id),
                'form_title'   => (string)($r->form_name ?: 'Elementor Form'),
                'entry_key'    => (string)$r->id,
                'submitted_at' => (string)$r->created_at,
                'source_url'   => (string)$r->referer,
                'fields'       => $fields,
            );
        }
        return $out;
    }

    // ------------------------------------------------------------------ Ninja Forms

    public static function nf_detect()
    {
        if (!function_exists('Ninja_Forms') && !post_type_exists('nf_sub')) {
            return null;
        }
        return array('storage' => true, 'forms' => array());
    }

    public static function nf_collect($sinceTs, $budget)
    {
        if (!post_type_exists('nf_sub')) {
            return array();
        }
        global $wpdb;
        // Field id -> label map (Ninja Forms 3 stores fields in nf3_fields).
        $labels = array();
        $ftable = $wpdb->prefix . 'nf3_fields';
        if (self::table_exists($ftable)) {
            foreach ($wpdb->get_results($wpdb->prepare('SELECT id, label FROM %i', $ftable)) as $f) {
                $labels[(string)$f->id] = (string)$f->label;
            }
        }
        $qa = array(
            'post_type'      => 'nf_sub',
            'post_status'    => 'any',
            'posts_per_page' => (int)min(self::MAX_ENTRIES, $budget),
            'orderby'        => 'date',
            'order'          => 'DESC',
            'no_found_rows'  => true,
            'suppress_filters' => true,
        );
        if ($sinceTs) {
            $qa['date_query'] = array(array('after' => gmdate('Y-m-d H:i:s', $sinceTs), 'column' => 'post_date_gmt'));
        }
        $q = new WP_Query($qa);
        $out = array();
        foreach ($q->posts as $p) {
            $formId = (string)get_post_meta($p->ID, '_form_id', true);
            $fields = array();
            foreach (get_post_meta($p->ID) as $mk => $mv) {
                if (strpos((string)$mk, '_field_') === 0) {
                    $fid = substr((string)$mk, 7);
                    $label = isset($labels[$fid]) ? $labels[$fid] : ('Field ' . $fid);
                    $val = is_array($mv) ? reset($mv) : $mv;
                    if ($val !== '' && $val !== null) {
                        $fields[$label] = maybe_unserialize($val);
                    }
                }
            }
            $out[] = array(
                'form_key'     => $formId !== '' ? $formId : 'nf',
                'form_title'   => (string)get_the_title($p->ID) ?: 'Ninja Form',
                'entry_key'    => (string)$p->ID,
                'submitted_at' => (string)$p->post_date_gmt,
                'source_url'   => '',
                'fields'       => $fields,
            );
        }
        return $out;
    }

    // ------------------------------------------------------------------ Fluent Forms

    public static function ff_detect()
    {
        global $wpdb;
        $table = $wpdb->prefix . 'fluentform_submissions';
        if (!self::table_exists($table)) {
            return null;
        }
        return array('storage' => true, 'forms' => array());
    }

    public static function ff_collect($sinceTs, $budget)
    {
        global $wpdb;
        $table = $wpdb->prefix . 'fluentform_submissions';
        if (!self::table_exists($table)) {
            return array();
        }
        $forms = $wpdb->prefix . 'fluentform_forms';
        $titles = array();
        if (self::table_exists($forms)) {
            foreach ($wpdb->get_results($wpdb->prepare('SELECT id, title FROM %i', $forms)) as $f) {
                $titles[(string)$f->id] = (string)$f->title;
            }
        }
        $where = '1=1';
        $args = array();
        if ($sinceTs) {
            $where .= ' AND created_at >= %s';
            $args[] = gmdate('Y-m-d H:i:s', $sinceTs);
        }
        $limit = (int)min(self::MAX_ENTRIES, $budget);
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders are passed as one array; $where is built only from fixed conditions with placeholders; read-only query on the form plugin's own table.
        $rows = $wpdb->get_results($wpdb->prepare("SELECT id, form_id, response, created_at, source_url FROM %i WHERE {$where} ORDER BY id DESC LIMIT %d", array_merge(array($table), $args, array($limit))));
        $out = array();
        foreach ((array)$rows as $r) {
            $fields = array();
            $decoded = json_decode((string)$r->response, true);
            if (is_array($decoded)) {
                foreach ($decoded as $k => $v) {
                    if ($v !== '' && $v !== null && !is_array($v)) {
                        $fields[(string)$k] = $v;
                    } elseif (is_array($v)) {
                        $fields[(string)$k] = $v;
                    }
                }
            }
            $out[] = array(
                'form_key'     => (string)$r->form_id,
                'form_title'   => isset($titles[(string)$r->form_id]) ? $titles[(string)$r->form_id] : 'Fluent Form',
                'entry_key'    => (string)$r->id,
                'submitted_at' => (string)$r->created_at,
                'source_url'   => isset($r->source_url) ? (string)$r->source_url : '',
                'fields'       => $fields,
            );
        }
        return $out;
    }

    // ------------------------------------------------------------------ Formidable Forms

    public static function frm_detect()
    {
        global $wpdb;
        $table = $wpdb->prefix . 'frm_items';
        if (!self::table_exists($table)) {
            return null;
        }
        return array('storage' => true, 'forms' => array());
    }

    public static function frm_collect($sinceTs, $budget)
    {
        global $wpdb;
        $items = $wpdb->prefix . 'frm_items';
        $metas = $wpdb->prefix . 'frm_item_metas';
        $fields = $wpdb->prefix . 'frm_fields';
        $forms = $wpdb->prefix . 'frm_forms';
        if (!self::table_exists($items) || !self::table_exists($metas)) {
            return array();
        }
        $labels = array();
        if (self::table_exists($fields)) {
            foreach ($wpdb->get_results($wpdb->prepare('SELECT id, name FROM %i', $fields)) as $f) {
                $labels[(string)$f->id] = (string)$f->name;
            }
        }
        $titles = array();
        if (self::table_exists($forms)) {
            foreach ($wpdb->get_results($wpdb->prepare('SELECT id, name FROM %i', $forms)) as $f) {
                $titles[(string)$f->id] = (string)$f->name;
            }
        }
        $where = '1=1';
        $args = array();
        if ($sinceTs) {
            $where .= ' AND created_at >= %s';
            $args[] = gmdate('Y-m-d H:i:s', $sinceTs);
        }
        $limit = (int)min(self::MAX_ENTRIES, $budget);
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders are passed as one array; $where is built only from fixed conditions with placeholders; read-only query on the form plugin's own table.
        $rows = $wpdb->get_results($wpdb->prepare("SELECT id, form_id, created_at FROM %i WHERE {$where} ORDER BY id DESC LIMIT %d", array_merge(array($items), $args, array($limit))));
        $out = array();
        foreach ((array)$rows as $r) {
            $mrows = $wpdb->get_results($wpdb->prepare('SELECT field_id, meta_value FROM %i WHERE item_id = %d', $metas, (int)$r->id));
            $f = array();
            foreach ((array)$mrows as $m) {
                if ($m->meta_value === '' || $m->meta_value === null) {
                    continue;
                }
                $label = isset($labels[(string)$m->field_id]) ? $labels[(string)$m->field_id] : ('Field ' . $m->field_id);
                $f[$label] = maybe_unserialize($m->meta_value);
            }
            $out[] = array(
                'form_key'     => (string)$r->form_id,
                'form_title'   => isset($titles[(string)$r->form_id]) ? $titles[(string)$r->form_id] : 'Formidable Form',
                'entry_key'    => (string)$r->id,
                'submitted_at' => (string)$r->created_at,
                'source_url'   => '',
                'fields'       => $f,
            );
        }
        return $out;
    }

    // ------------------------------------------------------------------ helpers

    private static function since_ts($since)
    {
        if (!$since) {
            return 0;
        }
        $ts = is_numeric($since) ? (int)$since : strtotime((string)$since . ' UTC');
        return $ts ? $ts : 0;
    }

    private static function table_exists($table)
    {
        global $wpdb;
        static $cache = array();
        if (isset($cache[$table])) {
            return $cache[$table];
        }
        $found = ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table);
        $cache[$table] = $found;
        return $found;
    }

    private static function flatten($v)
    {
        if (is_array($v)) {
            $parts = array();
            array_walk_recursive($v, function ($x) use (&$parts) {
                if ($x !== '' && $x !== null && !is_bool($x)) {
                    $parts[] = (string)$x;
                }
            });
            return implode(', ', $parts);
        }
        return trim((string)$v);
    }

    private static function clip($s, $max)
    {
        $s = trim((string)$s);
        return function_exists('mb_substr') ? mb_substr($s, 0, $max) : substr($s, 0, $max);
    }
}
