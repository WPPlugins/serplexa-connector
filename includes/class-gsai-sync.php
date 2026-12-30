<?php
if (!defined('ABSPATH')) {
    exit;
}

class GSAI_Sync
{
    /** @return true|WP_Error */
    public static function run()
    {
        $creds = GSAI_Credentials::get();
        if (!$creds || empty($creds['connected'])) {
            return new WP_Error('gsai_not_configured', 'Not connected.');
        }
        if (get_transient('gsai_sync_lock')) {
            return new WP_Error('gsai_locked', 'A sync is already running.');
        }
        set_transient('gsai_sync_lock', 1, 5 * MINUTE_IN_SECONDS);
        if (function_exists('set_time_limit')) {
            @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- a full sync can exceed the default 30 s on slow hosts; runs in WP-Cron or a signed request, never a page view.
        }
        try {
            $res = GSAI_Client::request('sync', GSAI_Collector::collect(), $creds);
            if (is_wp_error($res)) {
                self::status(array('last_error' => $res->get_error_message(), 'last_error_at' => time()));
                return $res;
            }
            self::status(array('last_sync' => time(), 'last_error' => '', 'website' => isset($res['website']) ? $res['website'] : null));
            if (!empty($res['activity_ack'])) {
                GSAI_Activity::ack($res['activity_ack']);
            }
            // A busy site can produce more entries than one batch: check in again soon instead of waiting an hour.
            if (GSAI_Activity::pending() > 50 && !wp_next_scheduled('gsai_sync_soon')) {
                wp_schedule_single_event(time() + 300, 'gsai_sync_soon');
            }

            $creds = self::apply_rotation($res, $creds);
            $resync = self::execute_commands($res, $creds) > 0;
            if ($resync) {
                delete_site_transient('update_plugins');
                delete_site_transient('update_themes');
                GSAI_Client::request('sync', GSAI_Collector::collect(), $creds);
            }
            return true;
        } finally {
            delete_transient('gsai_sync_lock');
        }
    }

    /**
     * Lightweight command poll (no data collection). Pings use this so queued work such as backups starts within seconds,
     * independent of WP-Cron and of any full sync that may already be running.
     * @return int|WP_Error number of commands executed
     */
    public static function poll_commands()
    {
        $creds = GSAI_Credentials::get();
        if (!$creds || empty($creds['connected'])) {
            return new WP_Error('gsai_not_configured', 'Not connected.');
        }
        $waited = 0;
        while (get_transient('gsai_poll_lock') && $waited < 15) {
            sleep(1);
            $waited++;
        }
        set_transient('gsai_poll_lock', 1, 2 * MINUTE_IN_SECONDS);
        try {
            $res = GSAI_Client::request('commands', array('plugin_version' => GSAI_VERSION), $creds);
            if (is_wp_error($res)) {
                self::status(array('last_error' => $res->get_error_message(), 'last_error_at' => time()));
                return $res;
            }
            $creds = self::apply_rotation($res, $creds);
            $n = self::execute_commands($res, $creds);
            if ($n > 0 && !wp_next_scheduled('gsai_sync_soon')) {
                wp_schedule_single_event(time() + 120, 'gsai_sync_soon');
            }
            return $n;
        } finally {
            delete_transient('gsai_poll_lock');
        }
    }

    /** Zero-touch credential rotation delivered over the verified channel. */
    private static function apply_rotation(array $res, array $creds)
    {
        if (!empty($res['rotate']['key_id']) && !empty($res['rotate']['secret']) && preg_match('/^gsk_[a-f0-9]{20}$/', $res['rotate']['key_id'])) {
            $new = $creds;
            $new['key_id'] = $res['rotate']['key_id'];
            $new['secret'] = $res['rotate']['secret'];
            $check = GSAI_Client::request('connect', array('site_url' => home_url('/'), 'plugin_version' => GSAI_VERSION), $new);
            if (!is_wp_error($check)) {
                GSAI_Credentials::save($new);
                self::log('rotate', 'completed', 'Credential rotated to ' . $new['key_id']);
                return $new;
            }
        }
        return $creds;
    }

    private static function execute_commands(array $res, array $creds)
    {
        $n = 0;
        if (!empty($res['commands']) && is_array($res['commands'])) {
            foreach (array_slice($res['commands'], 0, 10) as $cmd) {
                if (empty($cmd['id'])) {
                    continue;
                }
                $result = GSAI_Commands::execute($cmd);
                self::log($cmd['command'], $result['status'], $result['output']);
                GSAI_Client::request('command_result', array('id' => (int)$cmd['id'], 'status' => $result['status'], 'output' => substr($result['output'], 0, 4000)), $creds);
                $n++;
            }
        }
        return $n;
    }

    public static function status(array $merge = array())
    {
        $s = (array)get_option('gsai_status', array());
        if ($merge) {
            $s = array_merge($s, $merge);
            update_option('gsai_status', $s, false);
        }
        return $s;
    }

    public static function log($command, $status, $output)
    {
        $log = (array)get_option('gsai_command_log', array());
        array_unshift($log, array('time' => time(), 'command' => $command, 'status' => $status, 'output' => substr((string)$output, 0, 500)));
        update_option('gsai_command_log', array_slice($log, 0, 25), false);
    }
}
