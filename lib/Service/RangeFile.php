<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
/**
 * Sorted list of range starts on disk: header, then 6-byte records (IPv4) and 18-byte records (IPv6).
 * A lookup reads about 20 records and loads nothing into memory.
 */
class RangeFile {
	private const MAGIC = 'GGDB0001';
	private const NONE = '--';

	/**
	 * @param iterable<array{0: string, 1: string, 2: string}> $ranges first address, last address, country
	 * @return array{v4: int, v6: int} number of source ranges
	 */
	public static function write(string $path, iterable $ranges): array {
		$sets = [4 => [], 16 => []];
		foreach ($ranges as [$start, $end, $cc]) {
			$len = strlen($start);
			if ($len === strlen($end) && strcmp($start, $end) <= 0 && preg_match('/^[A-Z][A-Z0-9]$/', $cc)) {
				$sets[$len][] = $start . $end . $cc;
			}
		}
		$tmp = $path . '.part';
		$f = fopen($tmp, 'wb');
		if ($f === false) {
			throw new \RuntimeException(L::t('Could not write the database. Check permissions and free space'));
		}
		self::put($f, str_repeat("\0", 16));
		$counts = [];
		foreach ([4, 16] as $len) {
			$set = $sets[$len];
			$sets[$len] = [];
			sort($set, SORT_STRING);
			$counts[$len] = 0;
			$expect = str_repeat("\0", $len);
			$last = self::NONE;
			$buf = '';
			foreach ($set as $row) {
				$start = substr($row, 0, $len);
				$end = substr($row, $len, $len);
				$cc = substr($row, -2);
				if ($expect === null || strcmp($start, $expect) < 0) {
					// Overlap: the earlier range wins, only the rest of this one is used
					if ($expect === null || strcmp($end, $expect) < 0) {
						continue;
					}
					$start = $expect;
				} elseif (strcmp($start, $expect) > 0 && $last !== self::NONE) {
					$buf .= $expect . self::NONE;
					$counts[$len]++;
					$last = self::NONE;
				}
				if ($cc !== $last) {
					$buf .= $start . $cc;
					$counts[$len]++;
					$last = $cc;
				}
				$expect = Ip::next($end);
				if (strlen($buf) > 262144) {
					self::put($f, $buf);
					$buf = '';
				}
			}
			if ($expect !== null && $last !== self::NONE) {
				$buf .= $expect . self::NONE;
				$counts[$len]++;
			}
			self::put($f, $buf);
			$n[$len] = count($set);
			unset($set);
		}
		fseek($f, 0);
		self::put($f, self::MAGIC . pack('NN', $counts[4], $counts[16]));
		if (!fclose($f) || !rename($tmp, $path)) {
			throw new \RuntimeException(L::t('Could not write the database. Check permissions and free space'));
		}
		return ['v4' => $n[4], 'v6' => $n[16]];
	}

	private static function put($f, string $data): void {
		if (fwrite($f, $data) !== strlen($data)) {
			throw new \RuntimeException(L::t('Could not write the database. Check permissions and free space'));
		}
	}

	/**
	 * Every start of a new range for one family, in order.
	 *
	 * @return \Generator<array{0: string, 1: ?string}>
	 */
	public static function boundaries(string $path, int $len): \Generator {
		$f = fopen($path, 'rb');
		if ($f === false) {
			return;
		}
		[, $n4, $n6] = unpack('N2', (string)fread($f, 16), 8);
		$size = $len + 2;
		$left = ($len === 4 ? $n4 : $n6) * $size;
		if ($len === 16) {
			fseek($f, 16 + $n4 * 6);
		}
		while ($left > 0) {
			$chunk = (string)fread($f, min($left, $size * 4096));
			if ($chunk === '') {
				break;
			}
			while (strlen($chunk) % $size && !feof($f)) {
				$chunk .= fread($f, $size - strlen($chunk) % $size);
			}
			$left -= strlen($chunk);
			foreach (str_split($chunk, $size) as $rec) {
				$cc = substr($rec, $len);
				yield [substr($rec, 0, $len), $cc === self::NONE ? null : $cc];
			}
		}
		fclose($f);
	}

	public static function find(string $path, string $packed): ?string {
		$f = @fopen($path, 'rb');
		if ($f === false) {
			return null;
		}
		$head = fread($f, 16);
		if (strlen($head) !== 16 || !str_starts_with($head, self::MAGIC)) {
			fclose($f);
			return null;
		}
		[, $n4, $n6] = unpack('N2', $head, 8);
		$len = strlen($packed);
		$size = $len + 2;
		$base = $len === 4 ? 16 : 16 + $n4 * 6;
		$lo = 0;
		$hi = ($len === 4 ? $n4 : $n6) - 1;
		$cc = null;
		while ($lo <= $hi) {
			$mid = ($lo + $hi) >> 1;
			fseek($f, $base + $mid * $size);
			$rec = fread($f, $size);
			if (strcmp(substr($rec, 0, $len), $packed) <= 0) {
				$cc = substr($rec, $len, 2);
				$lo = $mid + 1;
			} else {
				$hi = $mid - 1;
			}
		}
		fclose($f);
		return $cc === self::NONE ? null : $cc;
	}
}
