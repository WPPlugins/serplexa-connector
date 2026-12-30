<?php
/**
 * Small file helpers.
 *
 * The plugin never writes files. The one thing WordPress functions cannot do is read large files in fixed-size
 * chunks for backups (WP_Filesystem has no partial reads, and loading a multi-gigabyte file into memory is not
 * possible), so those read-only stream helpers are kept here in one place.
 *
 * @package Serplexa_Connector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Direct filesystem helpers with one documented reason each.
 */
class GSAI_FS {

	/**
	 * Opens a file stream for chunked reading or appending.
	 *
	 * @param string $path File.
	 * @param string $mode fopen() mode.
	 * @return resource|false
	 */
	public static function open( $path, $mode ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- chunked streaming of files too large to hold in memory.
		return @fopen( $path, $mode );
	}

	/**
	 * Reads up to $length bytes from an open stream.
	 *
	 * @param resource $handle Stream.
	 * @param int      $length Bytes.
	 * @return string|false
	 */
	public static function read( $handle, $length ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- see open().
		return fread( $handle, $length );
	}

	/**
	 * Writes to an open stream.
	 *
	 * @param resource $handle Stream.
	 * @param string   $data   Bytes.
	 * @return int|false
	 */
	public static function write( $handle, $data ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see open().
		return fwrite( $handle, $data );
	}

	/**
	 * Closes a stream.
	 *
	 * @param resource $handle Stream.
	 */
	public static function close( $handle ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see open().
		fclose( $handle );
	}
}
