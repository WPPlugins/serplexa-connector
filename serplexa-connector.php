<?php
/**
 * Plugin Name:       Serplexa Connector
 * Description:       Connects this WordPress site to your Serplexa account for uptime and health monitoring, off-site backups, security checks and approved maintenance.
 * Version:           2.0.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Serplexa
 * Author URI:        https://serplexa.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       serplexa-connector
 *
 * @package Serplexa_Connector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Two copies of the connector active at once (for example a manually uploaded copy next to this one): load once.
if ( defined( 'GSAI_VERSION' ) ) {
	return;
}

define( 'GSAI_VERSION', '2.0.0' );
define( 'GSAI_FILE', __FILE__ );
define( 'GSAI_DIR', plugin_dir_path( __FILE__ ) );

require_once GSAI_DIR . 'includes/loader.php';
