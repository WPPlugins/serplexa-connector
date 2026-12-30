<?php
/**
 * Connector bootstrap, loaded by serplexa-connector.php after its constants are defined.
 *
 * @package Serplexa_Connector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'GSAI_FILE' ) ) {
	return;
}

/**
 * Display strings for the service this plugin connects to.
 *
 * @param string|null $key name, author, uri, description or panel. Null returns all of them.
 * @return array|string
 */
function gsai_brand( $key = null ) {
	$brand = array(
		'name'        => 'Serplexa',
		'author'      => 'Serplexa',
		'uri'         => 'https://serplexa.com/',
		'description' => '',
		'panel'       => 'Serplexa',
	);
	if ( null === $key ) {
		return $brand;
	}
	return isset( $brand[ $key ] ) ? $brand[ $key ] : '';
}

require_once GSAI_DIR . 'includes/class-gsai-fs.php';
require_once GSAI_DIR . 'includes/class-gsai-credentials.php';
require_once GSAI_DIR . 'includes/class-gsai-client.php';
require_once GSAI_DIR . 'includes/class-gsai-collector.php';
require_once GSAI_DIR . 'includes/class-gsai-commands.php';
require_once GSAI_DIR . 'includes/class-gsai-sync.php';
require_once GSAI_DIR . 'includes/class-gsai-activity.php';
require_once GSAI_DIR . 'includes/class-gsai-pull.php';
require_once GSAI_DIR . 'includes/class-gsai-malware.php';
require_once GSAI_DIR . 'includes/class-gsai-seo.php';
require_once GSAI_DIR . 'includes/class-gsai-content.php';
require_once GSAI_DIR . 'includes/class-gsai-forms.php';
require_once GSAI_DIR . 'includes/class-gsai-rest.php';
require_once GSAI_DIR . 'includes/class-gsai-admin.php';

register_activation_hook(
	GSAI_FILE,
	function () {
		if ( ! wp_next_scheduled( 'gsai_sync_event' ) ) {
			wp_schedule_event( time() + 300, 'hourly', 'gsai_sync_event' );
		}
		GSAI_Activity::install();
	}
);

register_deactivation_hook(
	GSAI_FILE,
	function () {
		wp_clear_scheduled_hook( 'gsai_sync_event' );
		wp_clear_scheduled_hook( 'gsai_sync_soon' );
		wp_clear_scheduled_hook( 'gsai_content_tick' );
		delete_option( 'gsai_content_job' );
		// No backup session stays open while the plugin is inactive.
		GSAI_Pull::revoke_all();
	}
);

add_action( 'gsai_sync_event', array( 'GSAI_Sync', 'run' ) );
add_action( 'gsai_sync_soon', array( 'GSAI_Sync', 'run' ) );
// Resumable content report: each tick sends a small slice and reschedules itself until done.
add_action( 'gsai_content_tick', array( 'GSAI_Content', 'tick' ) );

GSAI_Rest::init_hooks();
GSAI_Activity::init_hooks();

// Connector versions before 2.0 could add an emergency-recovery file to mu-plugins, and earlier builds stored remote
// sign-in, security-header and REST-hardening settings. This edition has none of these, so remove our own leftovers
// (only ever our exact file and option names) once, the first time an administrator loads wp-admin.
add_action(
	'admin_init',
	function () {
		if ( 2 <= (int) get_option( 'gsai_legacy_cleanup' ) || ! current_user_can( 'activate_plugins' ) ) {
			return;
		}
		foreach ( array( 'serplexa-emergency.php', 'globesign-emergency.php' ) as $gsai_file ) {
			$gsai_path = trailingslashit( WPMU_PLUGIN_DIR ) . $gsai_file;
			if ( file_exists( $gsai_path ) ) {
				wp_delete_file( $gsai_path );
			}
		}
		wp_clear_scheduled_hook( 'gsai_restore_tick' );
		delete_option( 'gsai_restore_job' );
		delete_option( 'gsai_wpconfig_backup' );
		delete_option( 'gsai_security_headers' );
		delete_option( 'gsai_htaccess_backup' );
		delete_option( 'gsai_rest_harden' );
		$gsai_settings = get_option( 'gsai_settings' );
		if ( is_array( $gsai_settings ) ) {
			unset( $gsai_settings['allow_plugin_updates'], $gsai_settings['allow_theme_updates'], $gsai_settings['allow_core_updates'], $gsai_settings['allow_sso'], $gsai_settings['sso_user'] );
			update_option( 'gsai_settings', $gsai_settings, false );
		}
		update_option( 'gsai_legacy_cleanup', 2, false );
	}
);

// Last sign-in time per user, for the "Administrator accounts" list in Serplexa.
add_action(
	'wp_login',
	function ( $user_login, $user ) {
		if ( $user instanceof WP_User ) {
			update_user_meta( $user->ID, 'gsai_last_login', time() );
		}
	},
	10,
	2
);

// Backup requests from the Serplexa backup server are answered early, before themes load, to keep them light.
add_action( 'plugins_loaded', array( 'GSAI_Pull', 'maybe_handle' ), 0 );

// Re-sync shortly after any plugin, theme or core update so Serplexa sees new versions quickly.
add_action(
	'upgrader_process_complete',
	function () {
		if ( GSAI_Credentials::is_connected() && ! wp_next_scheduled( 'gsai_sync_soon' ) ) {
			wp_schedule_single_event( time() + 120, 'gsai_sync_soon' );
		}
	},
	20
);

add_action( 'rest_api_init', array( 'GSAI_Rest', 'register' ) );

if ( is_admin() ) {
	GSAI_Admin::init();
}
