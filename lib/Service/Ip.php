<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

/**
 * Address helpers. A packed address is 4 bytes for IPv4 and 16 bytes for IPv6.
 * Packed addresses are compared with strcmp: PHP's < and > read strings like "1e10" as numbers.
 */
class Ip {
	private const RESERVED = [
		'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
		'::/128', '::1/128', 'fc00::/7', 'fe80::/10',
	];

	public static function pack(string $ip): ?string {
		$ip = trim($ip, " \t[]");
		if (($p = strpos($ip, '%')) !== false) {
			$ip = substr($ip, 0, $p);
		}
		$b = @inet_pton($ip);
		if ($b === false) {
			return null;
		}
		// IPv4-mapped IPv6 is judged as the IPv4 address it carries
		if (strlen($b) === 16 && str_starts_with($b, str_repeat("\0", 10) . "\xff\xff")) {
			return substr($b, 12);
		}
		return $b;
	}

	/** @return array{0: string, 1: string}|null first and last address of a network */
	public static function range(string $cidr): ?array {
		$parts = explode('/', trim($cidr), 2);
		$b = self::pack($parts[0]);
		if ($b === null) {
			return null;
		}
		$bits = strlen($b) * 8;
		if (!isset($parts[1])) {
			return [$b, $b];
		}
		if (!ctype_digit($parts[1])) {
			return null;
		}
		$len = (int)$parts[1];
		if ($bits === 32 && str_contains($parts[0], ':')) {
			$len -= 96;
		}
		if ($len < 0 || $len > $bits) {
			return null;
		}
		$mask = self::mask($len, $bits);
		return [$b & $mask, $b | ~$mask];
	}

	public static function mask(int $len, int $bits): string {
		$m = str_repeat("\xff", intdiv($len, 8));
		if ($len % 8) {
			$m .= chr((0xff << (8 - $len % 8)) & 0xff);
		}
		return str_pad($m, intdiv($bits, 8), "\0");
	}

	public static function in(string $packed, string $cidr): bool {
		$r = self::range($cidr);
		return $r !== null && strlen($r[0]) === strlen($packed) && strcmp($packed, $r[0]) >= 0 && strcmp($packed, $r[1]) <= 0;
	}

	public static function isReserved(string $packed): bool {
		foreach (self::RESERVED as $net) {
			if (self::in($packed, $net)) {
				return true;
			}
		}
		return false;
	}

	public static function isLoopback(string $packed): bool {
		return self::in($packed, '127.0.0.0/8') || self::in($packed, '::1');
	}

	/** Next address, or null after the last one */
	public static function next(string $b): ?string {
		for ($i = strlen($b) - 1; $i >= 0; $i--) {
			if ($b[$i] !== "\xff") {
				$b[$i] = chr(ord($b[$i]) + 1);
				return $b;
			}
			$b[$i] = "\0";
		}
		return null;
	}

	public static function previous(string $b): string {
		for ($i = strlen($b) - 1; $i >= 0; $i--) {
			if ($b[$i] !== "\0") {
				$b[$i] = chr(ord($b[$i]) - 1);
				break;
			}
			$b[$i] = "\xff";
		}
		return $b;
	}

	/** One IPv6 customer holds a whole /64, so bans and counters use that */
	public static function banKey(string $packed): string {
		return strlen($packed) === 4 ? inet_ntop($packed) : inet_ntop($packed & self::mask(64, 128)) . '/64';
	}
}
