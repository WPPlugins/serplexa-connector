<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Runs the few non-administrative tasks Serplexa can ask for: re-sync, clear caches, and build read-only reports
 * (SEO audit, content list, form entries). This edition never updates, installs, activates or deactivates plugins,
 * themes or WordPress core, never changes settings or files, and never signs anyone in. Every task must be:
 *  1) delivered inside a signature-verified response,
 *  2) on the local allow-list below and permitted by this site's own settings.
 */
class GSAI_Commands
{
    const ALLOWED = array('sync', 'flush_cache', 'seo_audit', 'list_content', 'list_form_submissions');

    public static function settings()
    {
        return wp_parse_args((array)get_option('gsai_settings', array()), array(
            'allow_cache_flush' => 1,
            'allow_backups' => 1,
            // The activity log records who signed in (with IP address and browser), so it stays off until a site
            // administrator turns it on in Settings > Serplexa.
            'activity_log' => 0,
        ));
    }

    /** @return array{status:string,output:string} */
    public static function execute(array $cmd)
    {
        $name = isset($cmd['command']) ? (string)$cmd['command'] : '';
        $payload = isset($cmd['payload']) && is_array($cmd['payload']) ? $cmd['payload'] : array();
        if (!in_array($name, self::ALLOWED, true)) {
            return self::result('failed', 'Command not allowed by connector.');
        }
        if (!empty($cmd['expires']) && (int)$cmd['expires'] < time()) {
            return self::result('failed', 'Command expired.');
        }
        $s = self::settings();

        switch ($name) {
            case 'sync':
                return self::result('completed', 'Sync scheduled.');
            case 'flush_cache':
                if (empty($s['allow_cache_flush'])) {
                    return self::result('failed', 'Cache flushing is disabled in the connector settings.');
                }
                return self::flush_cache();
            case 'seo_audit':
                $r = GSAI_Seo::run_and_report();
                return self::result($r['status'], $r['output']);
            case 'list_content':
                $types = isset($payload['types']) && is_array($payload['types']) ? $payload['types'] : array();
                $r = GSAI_Content::run_and_report($types);
                return self::result($r['status'], $r['output']);
            case 'list_form_submissions':
                $since = isset($payload['since']) ? (string)$payload['since'] : null;
                $r = GSAI_Forms::run_and_report($since);
                return self::result($r['status'], $r['output']);
        }
        return self::result('failed', 'Unknown command.');
    }

    private static function result($status, $output)
    {
        return array('status' => $status, 'output' => (string)$output);
    }

    private static function flush_cache()
    {
        $done = array();
        // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- triggering other cache plugins' own purge hooks.
        if (function_exists('wp_cache_flush')) { wp_cache_flush(); $done[] = 'object cache'; }
        if (function_exists('rocket_clean_domain')) { rocket_clean_domain(); $done[] = 'WP Rocket'; }
        if (function_exists('w3tc_flush_all')) { w3tc_flush_all(); $done[] = 'W3 Total Cache'; }
        if (function_exists('wp_cache_clear_cache')) { wp_cache_clear_cache(); $done[] = 'WP Super Cache'; }
        if (has_action('litespeed_purge_all')) { do_action('litespeed_purge_all'); $done[] = 'LiteSpeed Cache'; }
        if (function_exists('sg_cachepress_purge_cache')) { sg_cachepress_purge_cache(); $done[] = 'SiteGround Optimizer'; }
        if (class_exists('autoptimizeCache') && method_exists('autoptimizeCache', 'clearall')) { autoptimizeCache::clearall(); $done[] = 'Autoptimize'; }
        if (function_exists('wpfc_clear_all_cache')) { wpfc_clear_all_cache(true); $done[] = 'WP Fastest Cache'; }
        if (class_exists('Cache_Enabler') && method_exists('Cache_Enabler', 'clear_complete_cache')) { Cache_Enabler::clear_complete_cache(); $done[] = 'Cache Enabler'; }
        if (class_exists('comet_cache') && method_exists('comet_cache', 'clear')) { comet_cache::clear(); $done[] = 'Comet Cache'; }
        if (class_exists('Breeze_PurgeCache') && method_exists('Breeze_PurgeCache', 'breeze_cache_flush')) { Breeze_PurgeCache::breeze_cache_flush(); $done[] = 'Breeze'; }
        if (class_exists('Swift_Performance_Cache') && method_exists('Swift_Performance_Cache', 'clear_all_cache')) { Swift_Performance_Cache::clear_all_cache(); $done[] = 'Swift Performance'; }
        if (function_exists('WP_Optimize') && is_object(WP_Optimize()) && method_exists(WP_Optimize(), 'get_page_cache')) {
            $pc = WP_Optimize()->get_page_cache();
            if (is_object($pc) && method_exists($pc, 'purge') && $pc->purge()) { $done[] = 'WP-Optimize'; }
        }
        if (has_action('wphb_clear_page_cache')) { do_action('wphb_clear_page_cache'); $done[] = 'Hummingbird'; }
        if (has_action('rt_nginx_helper_purge_all')) { do_action('rt_nginx_helper_purge_all'); $done[] = 'Nginx Helper'; }
        if (has_action('cachify_flush_cache')) { do_action('cachify_flush_cache'); $done[] = 'Cachify'; }
        if (class_exists('WpeCommon')) {
            if (method_exists('WpeCommon', 'purge_memcached')) { @WpeCommon::purge_memcached(); }
            if (method_exists('WpeCommon', 'purge_varnish_cache')) { @WpeCommon::purge_varnish_cache(); }
            $done[] = 'WP Engine';
        }
        // Reset PHP's OPcache too — stale bytecode can keep serving old code even after every page/object cache is
        // cleared. Only when it is enabled and not restricted to CLI (opcache.restrict_api) for this request.
        if (function_exists('opcache_reset') && ini_get('opcache.enable') && @opcache_reset()) { $done[] = 'OPcache'; }
        // phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
        // Lets a host or plugin hook into Serplexa's cache clearing.
        do_action('gsai_flush_cache');
        if (function_exists('wp_cache_flush_runtime')) { wp_cache_flush_runtime(); }
        $done = array_values(array_unique($done));
        return self::result('completed', $done ? ('Flushed: ' . implode(', ', $done)) : 'No cache layer detected to flush (nothing to do).');
    }
}
