<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Stores the Serplexa credential encrypted with a key derived from this site's WordPress salts.
 * The secret is never displayed in the admin UI and never sent anywhere except as an HMAC key.
 */
class GSAI_Credentials
{
    const OPTION = 'gsai_credentials';

    /**
     * Local encryption key for the connection secret stored in the options table. It is derived on this site with
     * wp_salt() (the WordPress API for site-specific salts) and is never stored, logged or sent anywhere.
     */
    private static function key()
    {
        return hash_hmac('sha256', 'gsai-connector-credentials', wp_salt('secure_auth'), true);
    }

    public static function save(array $creds)
    {
        $json = wp_json_encode($creds);
        if (function_exists('openssl_encrypt')) {
            $iv = random_bytes(12);
            $tag = '';
            $ct = openssl_encrypt($json, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag);
            $stored = 'enc2:' . base64_encode($iv . $tag . $ct);
        } else {
            $stored = 'raw1:' . base64_encode($json);
        }
        update_option(self::OPTION, $stored, false);
    }

    /** Encrypts a short secret (e.g. a pull backup token) for storage in the options table. */
    public static function seal($plain)
    {
        if (!function_exists('openssl_encrypt')) {
            return 'raw1:' . base64_encode($plain);
        }
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plain, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag);
        return 'enc2:' . base64_encode($iv . $tag . $ct);
    }

    public static function unseal($stored)
    {
        $stored = (string)$stored;
        if (strpos($stored, 'raw1:') === 0) {
            $v = base64_decode(substr($stored, 5), true);
            return $v === false ? null : $v;
        }
        if (strpos($stored, 'enc2:') !== 0 || !function_exists('openssl_decrypt')) {
            return null;
        }
        $raw = base64_decode(substr($stored, 5), true);
        if ($raw === false || strlen($raw) < 29) {
            return null;
        }
        $v = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
        return $v === false ? null : $v;
    }

    public static function get()
    {
        $stored = get_option(self::OPTION, '');
        if (!is_string($stored) || $stored === '') {
            return null;
        }
        if (strpos($stored, 'enc2:') === 0 && function_exists('openssl_decrypt')) {
            $raw = base64_decode(substr($stored, 5), true);
            if ($raw === false || strlen($raw) < 29) {
                return null;
            }
            $json = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
        } elseif (strpos($stored, 'raw1:') === 0) {
            $json = base64_decode(substr($stored, 5), true);
        } else {
            return null;
        }
        $data = is_string($json) ? json_decode($json, true) : null;
        return is_array($data) && !empty($data['key_id']) && !empty($data['secret']) && !empty($data['api_url']) ? $data : null;
    }

    public static function is_connected()
    {
        $c = self::get();
        return $c && !empty($c['connected']);
    }

    /** Disconnects the site: forgets the credential and ends every open backup session immediately. */
    public static function clear()
    {
        delete_option(self::OPTION);
        delete_option('gsai_status');
        if (class_exists('GSAI_Pull')) {
            GSAI_Pull::revoke_all();
        }
    }

    /** Parses a dashboard-generated code: GSAI1.<base64url json {v,u,k,s,d}> */
    public static function parse_code($code)
    {
        $code = trim((string)$code);
        if (strpos($code, 'GSAI1.') !== 0) {
            return new WP_Error('gsai_code', __('This is not a Serplexa connection code.', 'serplexa-connector'));
        }
        $json = base64_decode(strtr(substr($code, 6), '-_', '+/'), true);
        $d = $json ? json_decode($json, true) : null;
        if (!is_array($d) || empty($d['u']) || empty($d['k']) || empty($d['s']) || !preg_match('/^gsk_[a-f0-9]{20}$/', $d['k'])) {
            return new WP_Error('gsai_code', __('The connection code is incomplete or damaged. Copy it again from Serplexa.', 'serplexa-connector'));
        }
        if (!self::url_allowed($d['u'])) {
            return new WP_Error('gsai_code', __('The Serplexa address must use HTTPS.', 'serplexa-connector'));
        }
        return array('api_url' => esc_url_raw($d['u']), 'key_id' => $d['k'], 'secret' => $d['s'], 'domain' => isset($d['d']) ? sanitize_text_field($d['d']) : '');
    }

    public static function url_allowed($url)
    {
        $scheme = wp_parse_url($url, PHP_URL_SCHEME);
        return $scheme === 'https' || ($scheme === 'http' && defined('GSAI_ALLOW_HTTP') && GSAI_ALLOW_HTTP);
    }
}
