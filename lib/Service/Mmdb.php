<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
/** Walks every network of a MaxMind DB file (format 2.0) and yields its country. */
class Mmdb {
	private string $d;
	private int $nodes;
	private int $bits;
	private int $version;
	private int $data;
	public int $built = 0;

	public function __construct(string $path) {
		$this->d = (string)file_get_contents($path);
		$marker = "\xab\xcd\xefMaxMind.com";
		$p = strrpos($this->d, $marker);
		if ($p === false) {
			throw new \InvalidArgumentException(L::t('The MMDB file is damaged or not supported'));
		}
		$p += strlen($marker);
		[$meta] = $this->decode($p, $p);
		$this->nodes = (int)$meta['node_count'];
		$this->bits = (int)$meta['record_size'];
		$this->version = (int)$meta['ip_version'];
		$this->built = (int)($meta['build_epoch'] ?? 0);
		if (!in_array($this->bits, [24, 28, 32], true)) {
			throw new \InvalidArgumentException(L::t('The MMDB file is damaged or not supported'));
		}
		$this->data = $this->nodes * intdiv($this->bits, 4) + 16;
	}

	/** @return \Generator<array{0: string, 1: string, 2: string}> */
	public function ranges(): \Generator {
		$v6 = $this->version === 6;
		$total = $v6 ? 128 : 32;
		$v4root = 0;
		if ($v6) {
			for ($i = 0; $i < 96 && $v4root < $this->nodes; $i++) {
				$v4root = $this->child($v4root, 0);
			}
		}
		$cache = [];
		$stack = [[0, 0, str_repeat("\0", $total / 8)]];
		while ($stack) {
			[$node, $depth, $prefix] = array_pop($stack);
			if ($node < $this->nodes) {
				// ::ffff:0:0/96, 2002::/16 and the like point back into the IPv4 tree
				if ($v6 && $node === $v4root && !($depth === 96 && trim($prefix, "\0") === '')) {
					continue;
				}
				if ($depth >= $total) {
					throw new \InvalidArgumentException(L::t('The MMDB file is damaged or not supported'));
				}
				$one = $prefix;
				$one[$depth >> 3] = chr(ord($one[$depth >> 3]) | (0x80 >> ($depth & 7)));
				$stack[] = [$this->child($node, 1), $depth + 1, $one];
				$stack[] = [$this->child($node, 0), $depth + 1, $prefix];
				continue;
			}
			if ($node === $this->nodes) {
				continue;
			}
			$off = $node - $this->nodes - 16;
			$cc = $cache[$off] ??= $this->country($off);
			if ($cc === '') {
				continue;
			}
			$end = $prefix | ~Ip::mask($depth, $total);
			if ($v6 && $depth >= 96 && str_starts_with($prefix, str_repeat("\0", 12))) {
				yield [substr($prefix, 12), substr($end, 12), $cc];
			} else {
				yield [$prefix, $end, $cc];
			}
		}
	}

	private function country(int $off): string {
		[$v] = $this->decode($this->data + $off, $this->data);
		$cc = is_array($v) ? ($v['country']['iso_code'] ?? $v['country_code'] ?? $v['registered_country']['iso_code'] ?? (is_string($v['country'] ?? null) ? $v['country'] : '')) : '';
		return is_string($cc) ? strtoupper($cc) : '';
	}

	private function child(int $node, int $side): int {
		$o = $node * intdiv($this->bits, 4);
		if ($this->bits === 24) {
			return unpack('N', "\0" . substr($this->d, $o + $side * 3, 3))[1];
		}
		if ($this->bits === 32) {
			return unpack('N', $this->d, $o + $side * 4)[1];
		}
		$mid = ord($this->d[$o + 3]);
		return $side === 0
			? (($mid >> 4) << 24) | unpack('N', "\0" . substr($this->d, $o, 3))[1]
			: (($mid & 15) << 24) | unpack('N', "\0" . substr($this->d, $o + 4, 3))[1];
	}

	/** @return array{0: mixed, 1: int} value and the offset after it */
	private function decode(int $p, int $base, int $depth = 0): array {
		if ($depth > 32 || !isset($this->d[$p])) {
			throw new \InvalidArgumentException(L::t('The MMDB file is damaged or not supported'));
		}
		$c = ord($this->d[$p++]);
		$type = $c >> 5;
		if ($type === 1) {
			$ss = ($c >> 3) & 3;
			$n = $ss === 3 ? 0 : $c & 7;
			for ($i = 0; $i <= $ss; $i++) {
				$n = ($n << 8) | ord($this->d[$p++]);
			}
			$n += [0, 2048, 526336, 0][$ss];
			return [$this->decode($base + $n, $base, $depth + 1)[0], $p];
		}
		if ($type === 0) {
			$type = ord($this->d[$p++]) + 7;
		}
		$size = $c & 31;
		if ($size > 28) {
			$k = $size - 28;
			$n = 0;
			for ($i = 0; $i < $k; $i++) {
				$n = ($n << 8) | ord($this->d[$p++]);
			}
			$size = [1 => 29, 2 => 285, 3 => 65821][$k] + $n;
		}
		if ($type === 7 || $type === 11) {
			$out = [];
			for ($i = 0; $i < $size; $i++) {
				$key = $i;
				if ($type === 7) {
					[$key, $p] = $this->decode($p, $base, $depth + 1);
				}
				[$out[$key], $p] = $this->decode($p, $base, $depth + 1);
			}
			return [$out, $p];
		}
		if ($type === 14) {
			return [$size !== 0, $p];
		}
		$raw = substr($this->d, $p, $size);
		$p += $size;
		if (in_array($type, [5, 6, 8, 9, 10], true)) {
			$n = 0;
			for ($i = 0, $l = strlen($raw); $i < $l; $i++) {
				$n = ($n << 8) | ord($raw[$i]);
			}
			return [$n, $p];
		}
		return [$type === 2 ? $raw : null, $p];
	}
}
