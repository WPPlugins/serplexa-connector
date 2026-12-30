<?php
/**
 * Removes everything the connector stored when it is deleted from Plugins.
 *
 * @package Serplexa_Connector
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$gsai_options = array(
	'gsai_credentials',
	'gsai_status',
	'gsai_settings',
	'gsai_command_log',
	'gsai_pull_jobs',
	'gsai_pull_stats',
	'gsai_restore_job',
	'gsai_restore_lock',
	'gsai_content_job',
	'gsai_rest_harden',
	'gsai_security_headers',
	'gsai_htaccess_backup',
	'gsai_wpconfig_backup',
	'gsai_emergency_helper',
	'gsai_legacy_cleanup',
	'gsai_malware_flagged_options',
	'gsai_activity_db',
	'gsai_activity_sessions',
	'gsai_activity_sent',
	// Left by connector versions before 2.0.
	'gsai_backup_job',
	'gsai_backup_lock',
	'gsai_backup_last_sizes',
	'gsai_backup_loopback',
	'gsai_index_state',
	'gsai_index_lock',
);
foreach ( $gsai_options as $gsai_option ) {
	delete_option( $gsai_option );
}
delete_transient( 'gsai_activity_db_retry' );

global $wpdb;
// The plugin's own activity log table.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'gsai_activity' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- removing the plugin's own table on uninstall.
// Single-use replay-protection markers (backup and API requests) and per-backup file-scan results.
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'gsai_pn_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- no API to delete options by prefix.
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'gsai_rn_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- no API to delete options by prefix.
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'gsai_ps_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- no API to delete options by prefix.

delete_metadata( 'user', 0, 'gsai_last_login', '', true );

foreach ( array( 'gsai_sync_event', 'gsai_sync_soon', 'gsai_content_tick', 'gsai_restore_tick', 'gsai_backup_tick', 'gsai_index_tick', 'gsai_index_tick_soon' ) as $gsai_hook ) {
	wp_clear_scheduled_hook( $gsai_hook );
}

// The emergency-recovery file left by connector versions before 2.0.
foreach ( array( 'serplexa-emergency.php', 'globesign-emergency.php' ) as $gsai_file ) {
	if ( file_exists( WPMU_PLUGIN_DIR . '/' . $gsai_file ) ) {
		wp_delete_file( WPMU_PLUGIN_DIR . '/' . $gsai_file );
	}
}
