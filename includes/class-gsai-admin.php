<?php
/**
 * Settings > Serplexa: connect the site, local permissions, and what is shared.
 *
 * @package Serplexa_Connector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Admin screen.
 */
class GSAI_Admin {

	const SLUG = 'serplexa-connector';

	/** Hooks. */
	public static function init() {
		add_action(
			'admin_menu',
			function () {
				add_options_page( 'Serplexa', 'Serplexa', 'manage_options', self::SLUG, array( __CLASS__, 'render' ) );
			}
		);
		add_action( 'admin_post_gsai_action', array( __CLASS__, 'handle' ) );
		add_filter(
			'plugin_action_links_' . plugin_basename( GSAI_FILE ),
			function ( $links ) {
				array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Settings', 'serplexa-connector' ) . '</a>' );
				return $links;
			}
		);
		// One notice, on the Plugins screen only, until the site is connected (it goes away by itself after that).
		add_action(
			'admin_notices',
			function () {
				$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
				if ( ! $screen || 'plugins' !== $screen->id || ! current_user_can( 'manage_options' ) || GSAI_Credentials::get() ) {
					return;
				}
				echo '<div class="notice notice-info is-dismissible"><p>';
				printf(
					/* translators: %s: link to the Serplexa settings screen. */
					esc_html__( 'Serplexa Connector is active. %s to start monitoring and backups.', 'serplexa-connector' ),
					'<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Connect this site', 'serplexa-connector' ) . '</a>'
				);
				echo '</p></div>';
			}
		);
	}

	/** @return string URL of the settings screen. */
	private static function url() {
		return admin_url( 'options-general.php?page=' . self::SLUG );
	}

	/**
	 * Stores a one-time notice and returns to the settings screen.
	 *
	 * @param string $msg  Message.
	 * @param string $type success, warning, error or info.
	 */
	private static function back( $msg, $type = 'success' ) {
		set_transient(
			'gsai_notice_' . get_current_user_id(),
			array(
				'msg'  => $msg,
				'type' => $type,
			),
			60
		);
		wp_safe_redirect( self::url() );
		exit;
	}

	/** Handles every form on the settings screen. */
	public static function handle() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'serplexa-connector' ), 403 );
		}
		check_admin_referer( 'gsai_action' );
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';

		switch ( $do ) {
			case 'connect':
				$parsed = GSAI_Credentials::parse_code( isset( $_POST['code'] ) ? sanitize_textarea_field( wp_unslash( $_POST['code'] ) ) : '' );
				if ( is_wp_error( $parsed ) ) {
					self::back( $parsed->get_error_message(), 'error' );
				}
				$res = GSAI_Client::request(
					'connect',
					array(
						'site_url'       => home_url( '/' ),
						'plugin_version' => GSAI_VERSION,
					),
					$parsed
				);
				if ( is_wp_error( $res ) ) {
					/* translators: %s: error message. */
					self::back( sprintf( __( 'Connection failed: %s', 'serplexa-connector' ), $res->get_error_message() ), 'error' );
				}
				$parsed['connected'] = 1;
				unset( $parsed['domain'] );
				GSAI_Credentials::save( $parsed );
				GSAI_Sync::status(
					array(
						'connected_at' => time(),
						'website'      => isset( $res['website'] ) ? $res['website'] : null,
						'last_error'   => '',
					)
				);
				if ( ! wp_next_scheduled( 'gsai_sync_event' ) ) {
					wp_schedule_event( time() + 3600, 'hourly', 'gsai_sync_event' );
				}
				$sync = GSAI_Sync::run();
				if ( is_wp_error( $sync ) ) {
					/* translators: %s: error message. */
					self::back( sprintf( __( 'Connected, but the first sync failed: %s', 'serplexa-connector' ), $sync->get_error_message() ), 'warning' );
				}
				self::back( __( 'Connected to Serplexa and synced.', 'serplexa-connector' ) );
				break;

			case 'generate':
				$api = isset( $_POST['api_base'] ) ? esc_url_raw( wp_unslash( $_POST['api_base'] ) ) : '';
				if ( ! $api || ! GSAI_Credentials::url_allowed( $api ) ) {
					self::back( __( 'Enter the HTTPS address of your Serplexa dashboard (for example https://app.serplexa.com).', 'serplexa-connector' ), 'error' );
				}
				$creds = array(
					'api_url'   => trailingslashit( $api ) . 'api/wp/index.php',
					'key_id'    => 'gsk_' . bin2hex( random_bytes( 10 ) ),
					'secret'    => rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' ),
					'connected' => 0,
				);
				GSAI_Credentials::save( $creds );
				$token = 'GSAIWP1.' . rtrim(
					strtr(
						base64_encode(
							wp_json_encode(
								array(
									'k'    => $creds['key_id'],
									's'    => $creds['secret'],
									'site' => home_url( '/' ),
								)
							)
						),
						'+/',
						'-_'
					),
					'='
				);
				set_transient( 'gsai_token_' . get_current_user_id(), $token, 10 * MINUTE_IN_SECONDS );
				self::back( __( 'Token created. Paste it into your website\'s WordPress tab in Serplexa, then click "Complete connection" here.', 'serplexa-connector' ) );
				break;

			case 'complete':
				$creds = GSAI_Credentials::get();
				if ( ! $creds ) {
					self::back( __( 'Create a token first.', 'serplexa-connector' ), 'error' );
				}
				$res = GSAI_Client::request(
					'connect',
					array(
						'site_url'       => home_url( '/' ),
						'plugin_version' => GSAI_VERSION,
					),
					$creds
				);
				if ( is_wp_error( $res ) ) {
					/* translators: %s: error message. */
					self::back( sprintf( __( 'Not connected yet: %s', 'serplexa-connector' ), $res->get_error_message() ), 'error' );
				}
				$creds['connected'] = 1;
				GSAI_Credentials::save( $creds );
				GSAI_Sync::status(
					array(
						'connected_at' => time(),
						'website'      => isset( $res['website'] ) ? $res['website'] : null,
					)
				);
				GSAI_Sync::run();
				self::back( __( 'Connected to Serplexa.', 'serplexa-connector' ) );
				break;

			case 'sync':
				$r = GSAI_Sync::run();
				self::back( is_wp_error( $r ) ? $r->get_error_message() : __( 'Sync complete.', 'serplexa-connector' ), is_wp_error( $r ) ? 'error' : 'success' );
				break;

			case 'settings':
				$settings = array();
				foreach ( array( 'allow_cache_flush', 'allow_backups', 'activity_log' ) as $k ) {
					$settings[ $k ] = empty( $_POST[ $k ] ) ? 0 : 1;
				}
				update_option( 'gsai_settings', $settings, false );
				if ( ! $settings['allow_backups'] ) {
					GSAI_Pull::revoke_all(); // any backup that was still running stops here
				}
				self::back( __( 'Permissions saved.', 'serplexa-connector' ) );
				break;

			case 'disconnect':
				GSAI_Credentials::clear();
				wp_clear_scheduled_hook( 'gsai_sync_soon' );
				wp_clear_scheduled_hook( 'gsai_content_tick' );
				delete_option( 'gsai_content_job' );
				self::back( __( 'Disconnected. Any backup in progress was stopped, and this site no longer sends data to Serplexa or accepts its requests. Remove the website in your Serplexa dashboard too.', 'serplexa-connector' ) );
				break;
		}
		self::back( __( 'Unknown action.', 'serplexa-connector' ), 'error' );
	}

	/**
	 * Prints one settings form.
	 *
	 * @param string $do     Action name.
	 * @param string $inner  Fields, already escaped by the caller.
	 * @param string $button Button label.
	 * @param string $class  Button classes.
	 */
	private static function form( $do, $inner, $button, $class = 'button button-primary' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin:0 0 12px">';
		wp_nonce_field( 'gsai_action' );
		echo '<input type="hidden" name="action" value="gsai_action"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		echo wp_kses(
			$inner,
			array(
				'p'        => array(),
				'label'    => array(),
				'br'       => array(),
				'span'     => array( 'class' => true ),
				'textarea' => array(
					'name'        => true,
					'rows'        => true,
					'class'       => true,
					'placeholder' => true,
					'required'    => true,
				),
				'input'    => array(
					'type'        => true,
					'name'        => true,
					'value'       => true,
					'class'       => true,
					'placeholder' => true,
					'required'    => true,
					'checked'     => true,
				),
			)
		);
		submit_button( $button, $class, 'submit', false );
		echo '</form>';
	}

	/** Settings screen. */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$creds    = GSAI_Credentials::get();
		$status   = GSAI_Sync::status();
		$settings = GSAI_Commands::settings();
		$uid      = get_current_user_id();
		$notice   = get_transient( 'gsai_notice_' . $uid );
		delete_transient( 'gsai_notice_' . $uid );
		$token = get_transient( 'gsai_token_' . $uid );
		delete_transient( 'gsai_token_' . $uid );
		$log = (array) get_option( 'gsai_command_log', array() );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Serplexa', 'serplexa-connector' ); ?></h1>
			<p><?php esc_html_e( 'Connects this site to your Serplexa account for uptime and health monitoring, off-site backups, security checks and maintenance you approve.', 'serplexa-connector' ); ?></p>
			<?php if ( is_array( $notice ) && ! empty( $notice['msg'] ) ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notice['type'] ); ?> is-dismissible"><p><?php echo esc_html( $notice['msg'] ); ?></p></div>
			<?php endif; ?>

			<div class="card" style="max-width:760px">
				<h2><?php esc_html_e( 'Connection', 'serplexa-connector' ); ?></h2>
				<?php if ( $creds && ! empty( $creds['connected'] ) ) : ?>
					<p><span class="dashicons dashicons-yes-alt" style="color:#00a32a"></span> <strong><?php esc_html_e( 'Connected', 'serplexa-connector' ); ?></strong>
						<?php
						if ( ! empty( $status['website']['name'] ) ) {
							echo ' &mdash; ' . esc_html( $status['website']['name'] );
						}
						?>
					</p>
					<table class="form-table" role="presentation">
						<tr><th><?php esc_html_e( 'Dashboard', 'serplexa-connector' ); ?></th><td><code><?php echo esc_html( (string) wp_parse_url( $creds['api_url'], PHP_URL_HOST ) ); ?></code></td></tr>
						<tr><th><?php esc_html_e( 'Credential ID', 'serplexa-connector' ); ?></th><td><code><?php echo esc_html( $creds['key_id'] ); ?></code></td></tr>
						<tr><th><?php esc_html_e( 'Last sync', 'serplexa-connector' ); ?></th><td>
							<?php
							if ( ! empty( $status['last_sync'] ) ) {
								/* translators: %s: time span, for example "5 mins". */
								echo esc_html( sprintf( __( '%s ago', 'serplexa-connector' ), human_time_diff( (int) $status['last_sync'] ) ) );
							} else {
								echo '&mdash;';
							}
							?>
						</td></tr>
						<tr><th><?php esc_html_e( 'Next scheduled sync', 'serplexa-connector' ); ?></th><td>
							<?php
							$next = wp_next_scheduled( 'gsai_sync_event' );
							if ( $next ) {
								/* translators: %s: time span, for example "40 mins". */
								echo esc_html( sprintf( __( 'in %s', 'serplexa-connector' ), human_time_diff( $next ) ) );
							} else {
								esc_html_e( 'Not scheduled (deactivate and activate the plugin)', 'serplexa-connector' );
							}
							?>
						</td></tr>
						<?php if ( ! empty( $status['last_error'] ) ) : ?>
							<tr><th><?php esc_html_e( 'Last error', 'serplexa-connector' ); ?></th><td style="color:#d63638"><?php echo esc_html( $status['last_error'] ); ?></td></tr>
						<?php endif; ?>
					</table>
					<?php self::form( 'sync', '', __( 'Sync now', 'serplexa-connector' ) ); ?>
				<?php elseif ( $creds ) : ?>
					<p><span class="dashicons dashicons-clock"></span> <strong><?php esc_html_e( 'Waiting for Serplexa', 'serplexa-connector' ); ?></strong></p>
					<?php if ( $token ) : ?>
						<p><?php esc_html_e( 'Copy this token now (it is shown only once) and paste it under "Token from plugin" on your website\'s WordPress tab in Serplexa:', 'serplexa-connector' ); ?></p>
						<textarea readonly rows="4" class="large-text code"><?php echo esc_textarea( $token ); ?></textarea>
					<?php endif; ?>
					<?php self::form( 'complete', '', __( 'Complete connection', 'serplexa-connector' ) ); ?>
				<?php else : ?>
					<p><span class="dashicons dashicons-warning" style="color:#dba617"></span> <strong><?php esc_html_e( 'Not connected', 'serplexa-connector' ); ?></strong></p>
					<p>
						<?php
						printf(
							/* translators: %s: link to serplexa.com. */
							esc_html__( 'You need a Serplexa account to use this plugin. Create one at %s, add this website, and copy the connection code it shows.', 'serplexa-connector' ),
							'<a href="https://serplexa.com/" target="_blank" rel="noopener noreferrer">serplexa.com</a>'
						);
						?>
					</p>
					<h3><?php esc_html_e( 'Option 1: Paste the connection code (recommended)', 'serplexa-connector' ); ?></h3>
					<?php self::form( 'connect', '<p><textarea name="code" rows="4" class="large-text code" placeholder="GSAI1." required></textarea></p>', __( 'Connect', 'serplexa-connector' ) ); ?>
					<h3><?php esc_html_e( 'Option 2: Create a token here', 'serplexa-connector' ); ?></h3>
					<?php self::form( 'generate', '<p><input type="url" name="api_base" class="regular-text" placeholder="https://app.serplexa.com" required></p>', __( 'Create token', 'serplexa-connector' ), 'button' ); ?>
					<p class="description">
						<?php
						printf(
							/* translators: 1: Terms of Service link, 2: Privacy Policy link. */
							esc_html__( 'Connecting sends this site\'s technical details to Serplexa as described below. See the %1$s and %2$s.', 'serplexa-connector' ),
							'<a href="https://serplexa.com/terms/" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Terms of Service', 'serplexa-connector' ) . '</a>',
							'<a href="https://serplexa.com/privacy/" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Privacy Policy', 'serplexa-connector' ) . '</a>'
						);
						?>
					</p>
				<?php endif; ?>
			</div>

			<?php if ( $creds ) : ?>
			<div class="card" style="max-width:760px">
				<h2><?php esc_html_e( 'What Serplexa may do on this site', 'serplexa-connector' ); ?></h2>
				<p><?php esc_html_e( 'Serplexa only reads information from this site. It never updates, installs, activates or deactivates plugins, themes or WordPress, never changes settings, users or content, and never signs anyone in. Turning a switch off takes effect immediately.', 'serplexa-connector' ); ?></p>
				<?php
				$labels = array(
					'allow_cache_flush'    => __( 'Clear caches', 'serplexa-connector' ),
					'allow_backups'        => __( 'Back up this site (the Serplexa backup server reads files and the database in short, signed requests; nothing is stored on this server)', 'serplexa-connector' ),
					'activity_log'         => __( 'Record an activity log (sign-ins and session length, content, plugin, theme, settings and media changes) and send it to Serplexa', 'serplexa-connector' ),
				);
				$boxes  = '';
				foreach ( $labels as $k => $label ) {
					$boxes .= '<p><label><input type="checkbox" name="' . esc_attr( $k ) . '" value="1"' . checked( ! empty( $settings[ $k ] ), true, false ) . '> ' . esc_html( $label ) . '</label></p>';
				}
				self::form( 'settings', $boxes, __( 'Save permissions', 'serplexa-connector' ), 'button' );

				if ( ! empty( $settings['activity_log'] ) ) {
					$pending = GSAI_Activity::pending();
					echo '<p class="description">' . esc_html(
						sprintf(
							/* translators: %d: number of activity log entries. */
							_n( 'Activity log: %d entry waiting to be sent. Entries are deleted from this site once Serplexa has stored them.', 'Activity log: %d entries waiting to be sent. Entries are deleted from this site once Serplexa has stored them.', $pending, 'serplexa-connector' ),
							$pending
						)
					) . '</p>';
				}
				?>
				<h3><?php esc_html_e( 'What is shared with Serplexa', 'serplexa-connector' ); ?></h3>
				<p class="description"><?php esc_html_e( 'WordPress, PHP and database versions; site and home URL; installed plugins and themes with versions and available updates; WP-Cron, debug and hardening status; Site Health counts; database size; and, when the activity log is on, which user signed in and what changed, and when. For backups, the files and database of this site are copied to Serplexa\'s backup storage; wp-config.php, authentication keys and salts, session tokens and this plugin\'s own connection secret are always left out. Passwords, cookies and database credentials are never sent.', 'serplexa-connector' ); ?></p>
				<?php self::form( 'disconnect', '', __( 'Disconnect', 'serplexa-connector' ), 'button button-link-delete' ); ?>
			</div>

			<div class="card" style="max-width:760px">
				<h2><?php esc_html_e( 'Backups', 'serplexa-connector' ); ?></h2>
				<p><?php esc_html_e( 'Backups are built on the Serplexa backup server: it reads this site\'s files and database in short, signed requests, so nothing is stored on this server and PHP time limits do not matter.', 'serplexa-connector' ); ?></p>
				<?php
				$ps = (array) get_option( 'gsai_pull_stats', array() );
				if ( ! empty( $ps['last'] ) ) {
					echo '<p class="description">' . esc_html(
						sprintf(
							/* translators: 1: backup number, 2: time span, 3: number of requests. */
							__( 'Backup #%1$d: last request %2$s ago (%3$d requests).', 'serplexa-connector' ),
							(int) $ps['job'],
							human_time_diff( (int) $ps['last'] ),
							(int) $ps['requests']
						)
					) . '</p>';
				}
				?>
			</div>
			<?php endif; ?>

			<?php if ( $log ) : ?>
			<div class="card" style="max-width:760px">
				<h2><?php esc_html_e( 'Recent requests from Serplexa', 'serplexa-connector' ); ?></h2>
				<table class="widefat striped"><thead><tr><th><?php esc_html_e( 'When', 'serplexa-connector' ); ?></th><th><?php esc_html_e( 'Action', 'serplexa-connector' ); ?></th><th><?php esc_html_e( 'Result', 'serplexa-connector' ); ?></th></tr></thead><tbody>
				<?php foreach ( $log as $row ) : ?>
					<tr><td><?php echo esc_html( wp_date( 'M j, H:i', (int) $row['time'] ) ); ?></td><td><code><?php echo esc_html( $row['command'] ); ?></code></td><td><strong><?php echo esc_html( $row['status'] ); ?></strong><br><small><?php echo esc_html( $row['output'] ); ?></small></td></tr>
				<?php endforeach; ?>
				</tbody></table>
			</div>
			<?php endif; ?>
		</div>
		<?php
	}
}
