<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Signed HTTP client for the Serplexa API.
 * Signature = HMAC-SHA256(secret, "POST\n<action>\n<timestamp>\n<nonce>\n<sha256(body)>").
 * Responses are verified with HMAC-SHA256(secret, "RESPONSE\n<nonce>\n<sha256(body)>").
 */
class GSAI_Client
{
    /** TLS verification for requests this site makes to itself: the same rule (and filter) WordPress core uses. */
    public static function local_ssl_verify()
    {
        return (bool)apply_filters('https_local_ssl_verify', false); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter.
    }

    public static function sign($secret, $method, $action, $ts, $nonce, $body)
    {
        return hash_hmac('sha256', strtoupper($method) . "\n" . $action . "\n" . $ts . "\n" . $nonce . "\n" . hash('sha256', $body), $secret);
    }

    /**
     * @return array|WP_Error decoded JSON response
     */
    public static function request($action, array $payload, $creds = null)
    {
        $creds = $creds ? $creds : GSAI_Credentials::get();
        if (!$creds) {
            return new WP_Error('gsai_not_configured', __('This site is not connected to Serplexa yet.', 'serplexa-connector'));
        }
        if (!GSAI_Credentials::url_allowed($creds['api_url'])) {
            return new WP_Error('gsai_insecure', __('Refusing to send data over an insecure connection.', 'serplexa-connector'));
        }
        $body = wp_json_encode($payload);
        $ts = (string)time();
        $nonce = bin2hex(random_bytes(16));
        $url = add_query_arg('action', $action, $creds['api_url']);
        $response = wp_remote_post($url, array(
            'timeout' => 45,
            'redirection' => 0,
            'sslverify' => true,
            'user-agent' => 'Serplexa-Connector/' . GSAI_VERSION . '; ' . home_url('/'),
            'headers' => array(
                'Content-Type' => 'application/json',
                'Accept' => 'application/json',
                'X-GSAI-Key' => $creds['key_id'],
                'X-GSAI-Timestamp' => $ts,
                'X-GSAI-Nonce' => $nonce,
                'X-GSAI-Signature' => self::sign($creds['secret'], 'POST', $action, $ts, $nonce, $body),
            ),
            'body' => $body,
        ));
        if (is_wp_error($response)) {
            return $response;
        }
        $code = (int)wp_remote_retrieve_response_code($response);
        $raw = (string)wp_remote_retrieve_body($response);
        $data = json_decode($raw, true);
        $sig = (string)wp_remote_retrieve_header($response, 'x-gsai-signature');
        $expected = hash_hmac('sha256', "RESPONSE\n" . $nonce . "\n" . hash('sha256', $raw), $creds['secret']);

        if ($sig === '' || !hash_equals($expected, strtolower($sig))) {
            // Unsigned responses are only acceptable as authentication errors (no trusted content is used).
            $msg = is_array($data) && !empty($data['error']) ? $data['error'] : sprintf(/* translators: %d: HTTP status code. */ __('Unexpected response from Serplexa (HTTP %d).', 'serplexa-connector'), $code);
            return new WP_Error('gsai_unverified', $msg, array('status' => $code));
        }
        if (!is_array($data)) {
            return new WP_Error('gsai_bad_json', __('Invalid response from Serplexa.', 'serplexa-connector'));
        }
        if ($code >= 400 || empty($data['ok'])) {
            return new WP_Error('gsai_api', !empty($data['error']) ? $data['error'] : sprintf('HTTP %d', $code), array('status' => $code));
        }
        return $data;
    }
}
