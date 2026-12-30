=== Serplexa Connector ===
Contributors: serplexa
Tags: monitoring, backup, uptime, maintenance, security
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 2.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Connects your WordPress site to Serplexa for uptime and health monitoring, off-site backups, and security and SEO checks.

== Description ==

Serplexa Connector links this WordPress site to your [Serplexa](https://serplexa.com/) account. Serplexa is a website performance monitoring tool: it watches your site around the clock, keeps off-site backups, and checks security, available updates and SEO, all from one dashboard. It finds issues and explains them; it does not fix them for you.

**This plugin needs a Serplexa account.** On its own it does nothing until you connect it. You can [create an account](https://app.serplexa.com/signup.php) or [check your website free](https://serplexa.com/free-audit/) first.

= Where you manage your site =

Monitoring, backups and reports are run from your Serplexa dashboard at app.serplexa.com, not inside WordPress. The connector adds one screen to WordPress (Settings > Serplexa) only to connect the site, choose what Serplexa may read, and disconnect. It has no store or upsell inside the WordPress dashboard.

= Read-only by design =

Serplexa cannot administer your site through this plugin. It never installs, updates, activates or deactivates plugins, themes or WordPress core, never creates, changes, deletes or signs in users, never changes settings or content, and never writes files. When Serplexa finds something that needs doing (an available update, spam content, a security setting), it tells you, and you make the change yourself in WordPress.

= What the connector does =

* Reports WordPress, PHP and database versions, installed plugins and themes, available updates, WP-Cron and debug status, hardening checks and Site Health counts, so Serplexa can show what needs attention.
* Clears your caching plugins' caches when you ask for it in Serplexa (can be turned off on this site).
* Lets the Serplexa backup server copy your files and database in short, signed requests. Backups are built and stored off this server, so nothing heavy runs on your hosting.
* Scans posts, comments, options and administrator accounts for signs of spam and malware injections, and reports what it finds. It never deletes anything.
* Optionally records an activity log (sign-ins, content, plugin, theme, settings and media changes). It is off until a site administrator turns it on in Settings > Serplexa.

= Security =

* Every request between Serplexa and your site is signed with HMAC-SHA256 using a secret only your site and your Serplexa account know, carries a timestamp and a single-use nonce, and travels over HTTPS. Unsigned requests are refused.
* The connection secret is stored encrypted (AES-256-GCM, when PHP's OpenSSL extension is available, as it is on almost every host) with a key derived from your site's WordPress salts.
* Passwords, cookies, session tokens, authentication keys and salts, and database credentials are never sent to Serplexa. Database backups leave out the keys and salts WordPress stores in the options table, logged-in session tokens and this plugin's own connection secret. File backups never include wp-config.php or any copy of it (such as wp-config.php.bak), .env files, key and password files, database dump files or version-control folders, and any file that contains WordPress keys, salts or the database password is skipped whatever its name.
* Disconnecting in Settings > Serplexa, turning backups off, or deactivating the plugin ends every open backup session immediately; requests for it are refused from then on.

== External services ==

This plugin connects to the Serplexa service, run by Serplexa ([serplexa.com](https://serplexa.com/)). Nothing is sent until a site administrator connects the site in Settings > Serplexa by pasting a connection code from their Serplexa account, or by creating a token there and adding it to their account.

After the site is connected:

* **Check-ins (app.serplexa.com, or the dashboard address in your connection code).** About once an hour, and right after updates, the site sends: WordPress, PHP and database server versions; site and home URL; installed plugins and themes with versions and available updates; WP-Cron, debug and hardening settings; Site Health counts; database size; the server's IP address and software name; and, if the activity log is on, the activity entries (user name, role, IP address, browser, what changed and when). In return it receives requests for the read-only reports and cache clearing listed here.
* **Backups (can be turned off in Settings > Serplexa).** When a backup runs, the Serplexa backup server requests the site's files and database contents in signed requests, and stores them in Serplexa's backup storage. wp-config.php and any copy of it, .env files, any other file containing authentication keys, salts or the database password, session tokens and the connection secret are always left out.
* **Reports you request.** When you start them in Serplexa, the site sends: an SEO summary of its pages (titles, descriptions, headings, links), a list of posts and pages, form submissions stored by supported form plugins (Gravity Forms, WPForms, Contact Form 7 with Flamingo or CFDB7, Elementor Forms, Ninja Forms, Fluent Forms, Formidable Forms), and malware scan results.

Serplexa [Terms of Service](https://serplexa.com/terms/) and [Privacy Policy](https://serplexa.com/privacy/).

== Installation ==

1. Install and activate the plugin from Plugins > Add New, or upload the zip.
2. In Serplexa, open your website and copy the connection code from its WordPress tab.
3. In WordPress, go to Settings > Serplexa, paste the code and click Connect.

The site checks in hourly through WP-Cron. If WP-Cron is disabled on your server, make sure a server cron job calls wp-cron.php.

== Frequently Asked Questions ==

= Do I need a Serplexa account? =

Yes. The plugin is the link between your site and the Serplexa service, and does nothing until it is connected.

= Can Serplexa change my site? =

No. The connector only reads information and answers backup requests. The one thing Serplexa can ask it to do is clear your caching plugins' caches, which you can switch off in Settings > Serplexa. Updates, plugin changes and clean-ups are always done by you in WordPress.

= Where are backups stored? =

Off this server, in Serplexa's backup storage. The site only answers short, signed read requests while a backup runs.

= How do I disconnect? =

Settings > Serplexa > Disconnect. Deleting the plugin also removes its settings and its activity log table.

== Screenshots ==

1. Settings > Serplexa before connecting: paste the connection code.
2. Connected: status, last sync and what Serplexa may read.

== Changelog ==

= 2.0.0 =
* First release on WordPress.org.
* Read-only: this edition cannot update, install, activate or deactivate plugins, themes or WordPress core, change or delete users, content or settings, write files, or sign anyone in.
* Database backups leave out authentication keys and salts, session tokens and the plugin's connection secret; file backups skip wp-config.php and any copy of it, .env, key and password files, database dumps, and any file containing keys, salts or the database password.
* Every request body from Serplexa is size-limited, signature-checked, then sanitised and validated before use; malware scan patterns are validated as plain text (2-100 characters, no control characters) before they are used or stored.
* Disconnecting, turning backups off or deactivating the plugin ends every open backup session at once.
* The activity log is off by default and is only recorded after an administrator turns it on.
* Plugin updates come from WordPress.org through the normal WordPress updater.
* The database export uses the WordPress database API only, with no shell commands.

== Upgrade Notice ==

= 2.0.0 =
First WordPress.org release. Future updates arrive through Dashboard > Updates.
