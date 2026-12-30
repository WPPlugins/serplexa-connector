<?php
/**
 * Serplexa — on-site SEO collector.
 *
 * Runs when the panel queues a `seo_audit` command. Some sites sit behind bot protection / a WAF that
 * answers the panel's direct requests with an HTTP 202 challenge page (so the panel's SEO audit sees no
 * title/meta). This collector runs ON the site itself — behind that protection — fetches the homepage,
 * robots.txt and the common sitemap URLs via a local loopback request, and POSTs them back to the panel's
 * signed `seo_report` endpoint (site → panel, which is never blocked). The panel then runs its own on-page
 * analysis on the real HTML.
 */

if (!defined('ABSPATH')) {
    exit;
}

class GSAI_Seo
{
    const HTML_CAP    = 2097152; // 2 MB — the panel API accepts up to 4 MB; leave headroom for JSON escaping
    const ROBOTS_CAP  = 16384;
    const SITEMAP_CAP = 8192;

    /** @return array{status:string,output:string} */
    public static function run_and_report()
    {
        if (function_exists('set_time_limit')) {
            @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- SEO collection runs in WP-Cron or a signed request, never a page view.
        }
        $home = home_url('/');
        $base = rtrim((string)preg_replace('#^(https?://[^/]+).*$#i', '$1', $home), '/');

        $h = self::get($home, self::HTML_CAP);
        if ($h['code'] === 0 && $h['body'] === '') {
            return array('status' => 'failed', 'output' => 'Could not fetch the homepage locally: ' . $h['error']);
        }

        $payload = array(
            'html'      => $h['body'],
            'home_code' => $h['code'],
            'final_url' => $home,
            'robots'    => self::get($base . '/robots.txt', self::ROBOTS_CAP),
            'sitemaps'  => array(
                'sitemap.xml'        => self::get($base . '/sitemap.xml', self::SITEMAP_CAP),
                'wp-sitemap.xml'     => self::get($base . '/wp-sitemap.xml', self::SITEMAP_CAP),
                'sitemap_index.xml'  => self::get($base . '/sitemap_index.xml', self::SITEMAP_CAP),
            ),
        );

        $resp = GSAI_Client::request('seo_report', $payload);
        if (is_wp_error($resp)) {
            return array('status' => 'failed', 'output' => 'Reporting SEO data to ' . gsai_brand('name') . ' failed: ' . $resp->get_error_message());
        }
        return array('status' => 'completed', 'output' => 'SEO data collected and sent (' . strlen($h['body']) . ' bytes of HTML, homepage HTTP ' . $h['code'] . ').');
    }

    /** Fetches a URL via a local request and returns {code, body (capped), error}. */
    private static function get($url, $cap)
    {
        $r = wp_remote_get($url, array(
            'timeout'     => 20,
            'redirection' => 5,
            'sslverify'   => GSAI_Client::local_ssl_verify(), // same rule core uses for requests a site makes to itself
            'user-agent'  => 'Mozilla/5.0 (compatible; Serplexa-SEO/1.0; +loopback)',
            'headers'     => array('Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ));
        if (is_wp_error($r)) {
            return array('code' => 0, 'body' => '', 'error' => $r->get_error_message());
        }
        $body = (string)wp_remote_retrieve_body($r);
        if (strlen($body) > $cap) {
            $body = substr($body, 0, $cap);
        }
        return array('code' => (int)wp_remote_retrieve_response_code($r), 'body' => $body, 'error' => '');
    }
}
