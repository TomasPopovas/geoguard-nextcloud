<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCA\GeoGuard\AppInfo\Application;
use OCP\Http\Client\IClientService;
use OCP\IAppConfig;
use OCP\IConfig;
use Psr\Log\LoggerInterface;

/** Local IP databases: download, import, rollback and the final answer about a country. */
class Sources {
	/** Known addresses used to reject a broken or mislabelled database */
	private const PROBES = ['77.88.8.8' => 'RU', '8.8.8.8' => 'US', '193.0.6.139' => 'NL'];
	private const RIRS = ['ripencc', 'arin', 'apnic', 'lacnic', 'afrinic'];
	private const TOR = [
		'https://check.torproject.org/torbulkexitlist',
		'https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst',
	];
	/** Monthly copy of DB-IP Lite kept by the ip-location-db project */
	private const DBIP_COPY = 'https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/';
	private const HOSTING = 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/';
	public const IDS = ['dbip', 'rir', 'cmu', 'custom', 'tor', 'hosting'];
	public const COUNTRY_IDS = ['custom', 'cmu', 'dbip', 'rir'];
	/** Codes that name no country */
	private const NOT_COUNTRY = ['EU', 'AP', 'ZZ', 'XX', 'T1', 'A1', 'A2', 'O1'];

	private ?string $dir = null;

	public function __construct(
		private IAppConfig $config,
		private IConfig $system,
		private IClientService $http,
		private Rules $rules,
		private LoggerInterface $logger,
	) {
	}

	private function path(string $id): string {
		if ($this->dir === null) {
			$this->dir = $this->system->getSystemValueString('datadirectory') . '/appdata_' . $this->system->getSystemValueString('instanceid') . '/geoguard';
		}
		return $this->dir . '/' . $id . '.gg';
	}

	/** @return array<string, array> */
	public function status(): array {
		$meta = $this->config->getValueArray(Application::ID, 'sources', []);
		$out = [];
		foreach (self::IDS as $id) {
			$out[$id] = array_replace(['version' => '', 'time' => 0, 'count' => 0, 'error' => '', 'tried' => 0], $meta[$id] ?? []);
			$out[$id]['ready'] = is_file($this->path($id));
			$out[$id]['previous'] = is_file($this->path($id) . '.prev');
		}
		return $out;
	}

	private function meta(string $id, array $values): void {
		$this->config->clearCache();
		$meta = $this->config->getValueArray(Application::ID, 'sources', []);
		$meta[$id] = array_replace($meta[$id] ?? [], $values);
		$this->config->setValueArray(Application::ID, 'sources', $meta);
	}

	/** Is at least one of the databases in use loaded? */
	public function hasCountries(?array $rules = null): bool {
		return $this->countryFiles($rules) !== [];
	}

	public static function known(?string $cc): ?string {
		return in_array($cc, self::NOT_COUNTRY, true) ? null : $cc;
	}

	/** @return array<string, string> loaded databases that the administrator has chosen to use */
	public function countryFiles(?array $rules = null): array {
		$use = ($rules ?? $this->rules->get())['use'];
		$out = [];
		foreach (self::COUNTRY_IDS as $id) {
			if (in_array($id, $use, true) && is_file($this->path($id))) {
				$out[$id] = $this->path($id);
			}
		}
		return $out;
	}

	/** @return array<string, string|null> what each database in use says */
	public function votes(string $packed, ?array $rules = null): array {
		return array_map(fn (string $file) => self::known(RangeFile::find($file, $packed)), $this->countryFiles($rules));
	}

	public function country(string $packed, ?array $rules = null): ?string {
		$rules ??= $this->rules->get();
		return self::decide($this->votes($packed, $rules), $rules['policy']);
	}

	public static function decide(array $votes, string $policy): ?string {
		$known = array_filter($votes);
		if (count($known) < 2) {
			return $known ? reset($known) : null;
		}
		if ($policy === 'strict') {
			return count(array_unique($known)) === 1 ? reset($known) : null;
		}
		if ($policy === 'majority') {
			$n = array_count_values($known);
			arsort($n);
			$top = array_keys($n);
			return $n[$top[0]] > 1 && (!isset($top[1]) || $n[$top[1]] < $n[$top[0]]) ? $top[0] : null;
		}
		if (isset($known['custom'])) {
			return $known['custom'];
		}
		// The Russian database decides whether an address is Russian, DB-IP decides the rest
		if (isset($known['cmu']) && ($known['cmu'] === 'RU' || ($known['dbip'] ?? '') === 'RU')) {
			return $known['cmu'];
		}
		return $known['dbip'] ?? $known['cmu'] ?? $known['rir'];
	}

	public function isTor(string $packed): bool {
		return RangeFile::find($this->path('tor'), $packed) === 'T1';
	}

	public function isHosting(string $packed): bool {
		return RangeFile::find($this->path('hosting'), $packed) === 'H1';
	}

	/** @throws \Exception with a message for the administrator */
	public function update(string $id): void {
		$this->meta($id, ['tried' => time()]);
		$files = [];
		try {
			switch ($id) {
				case 'dbip':
					$this->updateDbip();
					break;
				case 'rir':
					foreach (self::RIRS as $rir) {
						$files[] = $this->download("https://ftp.ripe.net/pub/stats/$rir/delegated-$rir-extended-latest");
					}
					$this->install($id, $this->delegated($files), gmdate('Y-m-d'), 50000);
					break;
				case 'tor':
					$list = null;
					foreach (self::TOR as $url) {
						try {
							$files[] = $list = $this->download($url);
							break;
						} catch (\Exception $e) {
							$last = $e;
						}
					}
					if ($list === null) {
						throw $last;
					}
					$this->install($id, $this->addresses([$list], 'T1'), gmdate('Y-m-d H:i'), 100);
					break;
				case 'hosting':
					$files[] = $this->download(self::HOSTING . 'ipv4.txt');
					$files[] = $this->download(self::HOSTING . 'ipv6.txt');
					$this->install($id, $this->addresses($files, 'H1'), gmdate('Y-m-d'), 5000);
					break;
				case 'custom':
					$url = $this->rules->get()['customUrl'];
					if ($url === '') {
						throw new \InvalidArgumentException(L::t('Enter the link to the database first'));
					}
					$files[] = $this->download($url);
					$this->importFile($id, $files[0]);
					break;
				default:
					throw new \InvalidArgumentException(L::t('This database can only be loaded from a file'));
			}
		} catch (\Exception $e) {
			$this->meta($id, ['error' => $e->getMessage()]);
			$this->logger->warning('GeoGuard: database {id} not updated: {error}', ['app' => Application::ID, 'id' => $id, 'error' => $e->getMessage()]);
			throw $e;
		} finally {
			array_map('unlink', array_filter($files, 'is_file'));
		}
	}

	/** The site of DB-IP first, then a copy of the same data on GitHub: some networks cut the first one off */
	private function updateDbip(): void {
		$files = [];
		try {
			$first = null;
			foreach ([gmdate('Y-m'), gmdate('Y-m', strtotime('first day of last month'))] as $version) {
				try {
					$files[] = $this->download("https://download.db-ip.com/free/dbip-country-lite-$version.csv.gz");
					$this->install('dbip', $this->csv($files[0]), $version, 50000);
					return;
				} catch (\Exception $e) {
					$first ??= $e;
					// The file of a new month appears with a delay (404); any other fault will hit both months
					if ($e->getCode() !== 404) {
						break;
					}
				}
			}
			try {
				$files[] = $info = $this->download(self::DBIP_COPY . 'package.json');
				$number = json_decode((string)file_get_contents($info), true)['version'] ?? '';
				$version = preg_match('/\.(20\d\d)(0[1-9]|1[0-2])\d*$/', (string)$number, $m) ? $m[1] . '-' . $m[2] : gmdate('Y-m');
				$now = $this->status()['dbip'];
				if ($now['ready'] && $now['version'] === $version) {
					// The copy has nothing newer yet
					$this->meta('dbip', ['error' => '']);
					return;
				}
				$files[] = $v4 = $this->download(self::DBIP_COPY . 'dbip-country-ipv4.csv');
				$files[] = $v6 = $this->download(self::DBIP_COPY . 'dbip-country-ipv6.csv');
				$this->install('dbip', (function () use ($v4, $v6): \Generator {
					yield from $this->csv($v4);
					yield from $this->csv($v6);
				})(), $version, 50000);
			} catch (\Exception $e) {
				throw new \RuntimeException($first->getMessage() . '. ' . L::t('Backup copy: %s', [$e->getMessage()]), 0, $e);
			}
		} finally {
			array_map('unlink', array_filter($files, 'is_file'));
		}
	}

	/** Import of a file given by the administrator: MMDB, CSV, or either inside gzip or zip */
	public function importFile(string $id, string $file): void {
		if (!in_array($id, ['cmu', 'custom', 'dbip'], true)) {
			throw new \InvalidArgumentException(L::t('This database cannot be loaded from a file'));
		}
		$temp = [];
		try {
			$head = (string)file_get_contents($file, false, null, 0, 4);
			if (str_starts_with($head, "PK\x03\x04")) {
				$temp[] = $file = $this->unzip($file);
			} elseif (str_starts_with($head, "\x1f\x8b")) {
				$temp[] = $plain = $this->temp();
				$in = gzopen($file, 'rb');
				$out = fopen($plain, 'wb');
				stream_copy_to_stream($in, $out);
				fclose($in);
				fclose($out);
				$file = $plain;
			}
			$version = gmdate('Y-m-d');
			if ($this->isMmdb($file)) {
				$db = new Mmdb($file);
				$version = $db->built ? gmdate('Y-m-d', $db->built) : $version;
				$ranges = $db->ranges();
			} else {
				$ranges = $this->csv($file);
			}
			$this->install($id, $ranges, $version, $id === 'dbip' ? 50000 : 1);
		} finally {
			array_map('unlink', array_filter($temp, 'is_file'));
		}
	}

	public function rollback(string $id): void {
		$path = $this->path($id);
		if (!in_array($id, self::IDS, true) || !is_file($path . '.prev')) {
			throw new \InvalidArgumentException(L::t('There is no previous version'));
		}
		rename($path, $path . '.swap');
		rename($path . '.prev', $path);
		rename($path . '.swap', $path . '.prev');
		$m = $this->status()[$id];
		$old = $m['old'] ?? ['version' => '', 'count' => 0, 'time' => 0];
		$this->meta($id, $old + ['old' => ['version' => $m['version'], 'count' => $m['count'], 'time' => $m['time']], 'error' => '']);
	}

	private function install(string $id, iterable $ranges, string $version, int $min): void {
		$path = $this->path($id);
		if (!is_dir(dirname($path)) && !mkdir(dirname($path), 0750, true) && !is_dir(dirname($path))) {
			throw new \RuntimeException(L::t('Could not write the database. Check permissions and free space'));
		}
		@set_time_limit(0);
		$new = $path . '.new';
		try {
			$n = RangeFile::write($new, $ranges);
			$count = $n['v4'] + $n['v6'];
			if ($count < $min) {
				throw new \RuntimeException(L::t('The new database has only %s records, the old one was kept', [$count]));
			}
			$this->probe($id, $new);
			if (is_file($path)) {
				copy($path, $path . '.prev');
			}
			// rename is atomic, so requests see either the old or the new file
			if (!rename($new, $path)) {
				throw new \RuntimeException(L::t('Could not write the database. Check permissions and free space'));
			}
		} finally {
			if (is_file($new)) {
				unlink($new);
			}
		}
		$m = $this->status()[$id];
		$this->meta($id, ['version' => $version, 'time' => time(), 'count' => $count, 'error' => '', 'old' => ['version' => $m['version'], 'count' => $m['count'], 'time' => $m['time']]]);
	}

	private function probe(string $id, string $file): void {
		if (in_array($id, ['dbip', 'rir'], true)) {
			$ok = 0;
			foreach (self::PROBES as $ip => $cc) {
				$ok += RangeFile::find($file, Ip::pack($ip)) === $cc ? 1 : 0;
			}
			if ($ok < 2) {
				throw new \RuntimeException(L::t('Known addresses were resolved wrongly, the old database was kept'));
			}
		} elseif ($id === 'cmu' && RangeFile::find($file, Ip::pack('77.88.8.8')) !== 'RU') {
			throw new \RuntimeException(L::t('Address 77.88.8.8 was not recognised as Russian. A file with countries in MMDB format is needed'));
		}
	}

	private function temp(): string {
		return tempnam(sys_get_temp_dir(), 'geoguard');
	}

	private function download(string $url): string {
		$file = $this->temp();
		try {
			$this->http->newClient()->get($url, [
				'sink' => $file,
				'timeout' => 300,
				'connect_timeout' => 15,
				// Give up when almost nothing arrives for 20 seconds
				'curl' => [CURLOPT_LOW_SPEED_LIMIT => 1024, CURLOPT_LOW_SPEED_TIME => 20],
			]);
			clearstatcache(true, $file);
			if (!filesize($file)) {
				throw new \RuntimeException('empty response');
			}
		} catch (\Exception $e) {
			@unlink($file);
			$code = $e->getCode();
			throw new \RuntimeException(L::t('Download from %1$s failed: %2$s', [(string)parse_url($url, PHP_URL_HOST), $code ? "HTTP $code" : (str_contains($e->getMessage(), 'Operation too slow') ? L::t('the connection stalled') : mb_substr($e->getMessage(), 0, 160))]), (int)$code, $e);
		}
		return $file;
	}

	private function isMmdb(string $file): bool {
		$size = filesize($file);
		$tail = (string)file_get_contents($file, false, null, max(0, $size - 131072));
		return str_contains($tail, "\xab\xcd\xefMaxMind.com");
	}

	private function unzip(string $file): string {
		$zip = new \ZipArchive();
		if ($zip->open($file) !== true) {
			throw new \InvalidArgumentException(L::t('The archive cannot be read'));
		}
		$best = null;
		$score = 0;
		for ($i = 0; $i < $zip->numFiles; $i++) {
			$name = strtolower($zip->getNameIndex($i));
			$s = str_ends_with($name, '.mmdb') ? (str_contains($name, 'asn') ? 0 : (str_contains($name, 'country') ? 3 : 2)) : (str_ends_with($name, '.csv') && $zip->numFiles === 1 ? 1 : 0);
			if ($s > $score) {
				[$best, $score] = [$i, $s];
			}
		}
		if ($best === null) {
			throw new \InvalidArgumentException(L::t('There is no MMDB file in the archive'));
		}
		if ($zip->statIndex($best)['size'] > 1024 ** 3) {
			throw new \InvalidArgumentException(L::t('The file in the archive is too large'));
		}
		$out = $this->temp();
		$from = $zip->getStream($zip->getNameIndex($best));
		$to = fopen($out, 'wb');
		stream_copy_to_stream($from, $to);
		fclose($from);
		fclose($to);
		$zip->close();
		return $out;
	}

	/** Lines "first,last,CC" or "network/len,CC", plain or gzipped */
	private function csv(string $file): \Generator {
		$f = gzopen($file, 'rb');
		try {
			while (($line = gzgets($f, 4096)) !== false) {
				$r = str_getcsv(trim($line), str_contains($line, ';') ? ';' : ',', '"', '');
				if (isset($r[1]) && str_contains((string)$r[0], '/')) {
					$range = Ip::range($r[0]);
					if ($range) {
						yield [$range[0], $range[1], strtoupper(trim($r[1]))];
					}
				} elseif (isset($r[2])) {
					$a = Ip::pack((string)$r[0]);
					$b = Ip::pack((string)$r[1]);
					if ($a !== null && $b !== null) {
						yield [$a, $b, strtoupper(trim($r[2]))];
					}
				}
			}
		} finally {
			gzclose($f);
		}
	}

	/** Registry statistics: registry|CC|type|start|value|date|status */
	private function delegated(array $files): \Generator {
		foreach ($files as $file) {
			$n = 0;
			$f = fopen($file, 'rb');
			while (($line = fgets($f)) !== false) {
				$r = explode('|', $line);
				if (!isset($r[6]) || !in_array(trim($r[6]), ['allocated', 'assigned'], true)) {
					continue;
				}
				if ($r[2] === 'ipv4') {
					$start = ip2long($r[3]);
					if ($start !== false) {
						yield [pack('N', $start), pack('N', min(0xffffffff, $start + (int)$r[4] - 1)), $r[1]];
						$n++;
					}
				} elseif ($r[2] === 'ipv6' && ($range = Ip::range($r[3] . '/' . $r[4]))) {
					yield [$range[0], $range[1], $r[1]];
					$n++;
				}
			}
			fclose($f);
			if ($n < 1000) {
				throw new \RuntimeException(L::t('Data of one registry is incomplete, the old database was kept'));
			}
		}
	}

	/** One address or network per line */
	private function addresses(array $files, string $code): \Generator {
		foreach ($files as $file) {
			foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
				$r = Ip::range(trim($line));
				if ($r !== null) {
					yield [$r[0], $r[1], $code];
				}
			}
		}
	}
}
