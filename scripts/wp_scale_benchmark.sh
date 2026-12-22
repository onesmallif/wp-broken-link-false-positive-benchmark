#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="/Users/glm/.gemini/antigravity/scratch/wp-broken-link-guard"
BENCH_DIR="/Users/glm/.gemini/antigravity/scratch/wp-broken-link-false-positive-benchmark"
WORK_DIR="/Users/glm/.gemini/antigravity/brain/1e19af33-33fc-49e2-ab78-c6343395de72/scratch/wp-scale-bench"
WP_DIR="${WORK_DIR}/wordpress"
DB_DIR="${WORK_DIR}/mariadb-data"
SOCK="/tmp/lg-scale-bench.sock"
MOCK_PORT=18961

rm -rf "${WORK_DIR}" "${SOCK}"
mkdir -p "${WP_DIR}" "${DB_DIR}" "${BENCH_DIR}/results"

MARIADB_PID=""
MOCK_PID=""
cleanup() {
  kill "${MOCK_PID}" 2>/dev/null || true
  kill "${MARIADB_PID}" 2>/dev/null || true
  rm -rf "${WORK_DIR}" "${SOCK}"
}
trap cleanup EXIT

# 1. Start MariaDB 13.1.2
mariadb-install-db --datadir="${DB_DIR}" --auth-root-authentication-method=normal >/dev/null 2>&1
mariadbd --no-defaults --datadir="${DB_DIR}" --socket="${SOCK}" --skip-networking --log-error="${WORK_DIR}/mariadb.log" &
MARIADB_PID=$!
for i in $(seq 1 30); do
  mariadb --socket="${SOCK}" -u root -e "SELECT 1;" >/dev/null 2>&1 && break
  sleep 0.5
done
mariadb --socket="${SOCK}" -u root -e "CREATE DATABASE wp_scale CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; CREATE USER 'wp'@'localhost' IDENTIFIED BY 'wp'; GRANT ALL PRIVILEGES ON wp_scale.* TO 'wp'@'localhost'; FLUSH PRIVILEGES;"

# 2. Install WordPress 7.2 + LinkGauge v1.4.0
unzip -q /Users/glm/.wp-cli/cache/core/wordpress-7.2-en_US.zip -d "${WORK_DIR}"
cd "${WP_DIR}"
wp config create --dbname=wp_scale --dbuser=wp --dbpass=wp --dbhost="localhost:${SOCK}" >/dev/null
wp core install --url="http://127.0.0.1:18960" --title="LinkGauge Scale Benchmark" --admin_user=admin --admin_password=benchpass --admin_email=bench@example.test --skip-email >/dev/null
git -C "${REPO_DIR}" archive release/wporg-1.4.0 linkgauge | tar -x -C "${WP_DIR}/wp-content/plugins"
wp plugin activate linkgauge >/dev/null

# 3. Measure 1,000 links (200 posts x 5 unique links) + 100 Undo snapshots, then scale to 10,000 links (1,000 posts x 10 unique links)
BENCH_OUT="${BENCH_DIR}/results/wp_scale_v140.json" php -d memory_limit=256M -r '
define( "WP_USE_THEMES", false );
require_once getenv("PWD") . "/wp-load.php";
wp_set_current_user( 1 );

use OneSmallIf\LinkGauge\Plugin;
use OneSmallIf\LinkGauge\Prober;

$core = Plugin::instance();
$repo = $core->repository();
$sch  = $core->scheduler();
$mut  = $core->mutator();
global $wpdb;

function table_metrics( wpdb $wpdb ): array {
	$tables = array(
		"oslg_links"     => $wpdb->prefix . "oslg_links",
		"oslg_instances" => $wpdb->prefix . "oslg_instances",
		"oslg_undo_log"  => $wpdb->prefix . "oslg_undo_log",
	);
	$out = array();
	$total_bytes = 0;
	foreach ( $tables as $k => $tbl ) {
		$wpdb->query( "ANALYZE TABLE `{$tbl}`" );
		$rows = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `{$tbl}`" );
		$bytes = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s",
			$tbl
		) );
		$total_bytes += $bytes;
		$out[ $k ] = array(
			"rows"     => $rows,
			"bytes"    => $bytes,
			"size_mb"  => round( $bytes / ( 1024 * 1024 ), 3 ),
		);
	}
	$out["total_bytes"] = $total_bytes;
	$out["total_mb"]    = round( $total_bytes / ( 1024 * 1024 ), 3 );
	return $out;
}

function run_tier( int $num_posts, int $links_per_post, int $undo_count ): array {
	global $wpdb;
	$core = Plugin::instance();
	$repo = $core->repository();
	$sch  = $core->scheduler();
	$mut  = $core->mutator();

	// Clean slate for exact isolated tier measurement
	$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}oslg_links" );
	$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}oslg_instances" );
	$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}oslg_undo_log" );
	$wpdb->query( "DELETE FROM {$wpdb->posts} WHERE post_type = '\''post'\''" );
	$wpdb->query( "DELETE FROM {$wpdb->postmeta} WHERE post_id NOT IN (SELECT ID FROM {$wpdb->posts})" );
	wp_cache_flush();

	$post_ids = array();
	$link_idx = 0;
	for ( $i = 1; $i <= $num_posts; $i++ ) {
		$anchors = array();
		for ( $j = 1; $j <= $links_per_post; $j++ ) {
			$link_idx++;
			$host = "partner-" . ( ( $link_idx % 40 ) + 1 ) . ".example";
			$anchors[] = sprintf( "<a href=\"https://%s/article-%d\">Reference %d</a>", $host, $link_idx, $link_idx );
		}
		$body = "<p>WordPress care audit post #{$i}. " . implode( " | ", $anchors ) . "</p>\n" . str_repeat( "<p>Representative editorial paragraph for realistic Undo snapshot storage sizing in WordPress posts.</p>\n", 8 );
		$pid = wp_insert_post( array(
			"post_title"   => "Benchmark Post #{$i}",
			"post_status"  => "publish",
			"post_type"    => "post",
			"post_content" => $body,
		) );
		$post_ids[] = (int) $pid;
	}

	// Measure full indexing pass across all posts
	$mem_before_index = memory_get_usage( true );
	$t0 = microtime( true );
	foreach ( $post_ids as $pid ) {
		$sch->index_single_post( get_post( $pid ), true );
	}
	$index_sec = round( microtime( true ) - $t0, 3 );
	$mem_after_index = memory_get_usage( true );
	$peak_after_index = memory_get_peak_usage( true );

	// Measure 15-URL batch classification + DB recording latency (simulated fast HTTP responses to measure pure LinkGauge PHP+DB overhead)
	$sample_ids = $wpdb->get_col( "SELECT id FROM {$wpdb->prefix}oslg_links ORDER BY id ASC LIMIT 15" );
	$t_batch = microtime( true );
	foreach ( $sample_ids as $k => $lid ) {
		$code = ( 0 === $k % 5 ) ? 404 : ( ( 1 === $k % 5 ) ? 403 : ( ( 2 === $k % 5 ) ? 503 : 200 ) );
		$res = Prober::classify_response( $code, $code === 403 ? array( "cf-mitigated" => "challenge" ) : array(), "", "https://partner-1.example/test", 0, "head" );
		$repo->record_probe_result( (int) $lid, $res, 30 );
	}
	$batch15_ms = round( ( microtime( true ) - $t_batch ) * 1000, 2 );

	// Execute real Undo snapshots so oslg_undo_log reflects real-world post HTML snapshots
	$undo_ids = $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}oslg_links ORDER BY id ASC LIMIT %d", $undo_count ) );
	$t_undo = microtime( true );
	foreach ( $undo_ids as $idx => $lid ) {
		$mut->edit_link_across_posts( (int) $lid, "https://updated-partner.example/fixed-" . ( $idx + 1 ) );
	}
	$undo_sec = round( microtime( true ) - $t_undo, 3 );

	// Measure B7 zero-OOM builder preview query time
	delete_transient( "oslg_builder_preview_counts" );
	$t_b7 = microtime( true );
	$b7 = $repo->get_builder_link_preview_counts();
	$b7_ms = round( ( microtime( true ) - $t_b7 ) * 1000, 2 );

	$tables = table_metrics( $wpdb );
	return array(
		"posts"                     => $num_posts,
		"unique_links_seeded"       => $num_posts * $links_per_post,
		"undo_snapshots_created"    => $undo_count,
		"index_wall_seconds"        => $index_sec,
		"index_links_per_second"    => round( ( $num_posts * $links_per_post ) / max( 0.001, $index_sec ), 1 ),
		"batch_15_db_record_ms"     => $batch15_ms,
		"undo_100_edits_seconds"    => $undo_sec,
		"b7_preview_query_ms"       => $b7_ms,
		"php_memory_after_index_mb" => round( $mem_after_index / ( 1024 * 1024 ), 2 ),
		"php_peak_memory_mb"        => round( $peak_after_index / ( 1024 * 1024 ), 2 ),
		"mariadb_tables"            => $tables,
	);
}

$tier_1k  = run_tier( 200, 5, 100 );
$tier_10k = run_tier( 1000, 10, 100 );

$payload = array(
	"benchmark"      => "linkgauge-wp-local-scale-v1.4.0",
	"measured_at"    => gmdate( "Y-m-d\TH:i:s\Z" ),
	"environment"    => array(
		"plugin_version" => OSLG_VERSION,
		"wordpress"      => get_bloginfo( "version" ),
		"php"            => PHP_VERSION,
		"database"       => $wpdb->db_version(),
		"os"             => PHP_OS_FAMILY,
	),
	"notes"          => "Measured on local WordPress 7.2 + MariaDB with real LinkGauge v1.4.0 indexing, HTML mutation + Undo snapshot storage, and DB recording. Batch-15 timing isolates PHP classification + MariaDB write overhead excluding remote network latency; real remote scan wall time scales linearly with configured per-domain rate limit (1.5s/host) and 18s per-tick cron budget.",
	"tiers"          => array(
		"links_1000"  => $tier_1k,
		"links_10000" => $tier_10k,
	),
);

file_put_contents( getenv("BENCH_OUT"), json_encode( $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );
echo json_encode( $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";
'
echo "WP_SCALE_BENCHMARK_COMPLETE"
