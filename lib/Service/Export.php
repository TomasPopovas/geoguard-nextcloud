<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCP\IConfig;

/** The country rules as files for nginx, nftables and fail2ban. */
class Export {
	public const FILES = ['nginx' => 'geoguard-nginx.conf', 'nftables' => 'geoguard.nft', 'fail2ban' => 'geoguard-fail2ban.txt'];

	public function __construct(
		private Rules $rules,
		private Sources $sources,
		private IConfig $config,
	) {
	}

	public function make(string $format): string {
		return match ($format) {
			'nginx' => $this->nginx(),
			'nftables' => $this->nftables(),
			'fail2ban' => $this->fail2ban(),
			default => throw new \InvalidArgumentException(L::t('Invalid value: %s', [$format])),
		};
	}

	/** Is an address of this country turned away for everybody? */
	private function closed(?string $cc, array $rules, array $personal): bool {
		if ($cc === null) {
			return !$rules['unknownAllow'];
		}
		if (isset($personal[$cc])) {
			// Someone on a trip may come from there: only Nextcloud can tell who it is
			return false;
		}
		return in_array($cc, $rules['countries'], true) !== ($rules['list'] === 'allow');
	}

	/** @return \Generator<array{0: string, 1: string}> closed ranges of one family */
	private function denied(int $len): \Generator {
		$rules = $this->rules->get();
		$today = date('Y-m-d');
		$personal = [];
		$trusted = [['r' => Ip::range($len === 4 ? '127.0.0.0/8' : '::1')]];
		foreach (['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10'] as $net) {
			$trusted[] = ['r' => Ip::range($net)];
		}
		foreach ($rules['exceptions'] as $e) {
			if ($e['until'] !== null && $e['until'] < $today) {
				continue;
			}
			if ($e['type'] === 'net') {
				$trusted[] = ['r' => Ip::range($e['value'])];
			} else {
				$personal += array_fill_keys($e['countries'], true);
			}
		}
		// Every source is a sorted list of points where its answer changes
		$points = [];
		foreach ($trusted as ['r' => $r]) {
			if (strlen($r[0]) === $len) {
				$points[$r[0]] = ($points[$r[0]] ?? 0) + 1;
				$after = Ip::next($r[1]);
				if ($after !== null) {
					$points[$after] = ($points[$after] ?? 0) - 1;
				}
			}
		}
		ksort($points, SORT_STRING);
		$marks = (function () use ($points): \Generator {
			$n = 0;
			foreach ($points as $p => $d) {
				$n += $d;
				yield [(string)$p, $n > 0 ? 'yes' : null];
			}
		})();
		$streams = ['trusted' => $marks];
		foreach ($this->sources->countryFiles() as $id => $file) {
			$streams[$id] = RangeFile::boundaries($file, $len);
		}
		$state = array_fill_keys(array_keys($streams), null);
		$at = str_repeat("\0", $len);
		$open = null;
		$memo = [];
		while (true) {
			$next = null;
			foreach ($streams as $id => $s) {
				while ($s->valid() && strcmp($s->current()[0], $at) <= 0) {
					$state[$id] = $s->current()[1];
					$s->next();
				}
				if ($s->valid() && ($next === null || strcmp($s->current()[0], $next) < 0)) {
					$next = $s->current()[0];
				}
			}
			$key = implode('|', $state);
			$memo[$key] ??= (function () use ($state, $rules, $personal): int {
				if ($state['trusted'] !== null) {
					return 0;
				}
				unset($state['trusted']);
				$votes = array_map([Sources::class, 'known'], $state);
				return $this->closed(Sources::decide($votes, $rules['policy']), $rules, $personal) ? 1 : 0;
			})();
			if ($memo[$key] && $open === null) {
				$open = $at;
			} elseif (!$memo[$key] && $open !== null) {
				yield [$open, Ip::previous($at)];
				$open = null;
			}
			if ($next === null) {
				break;
			}
			$at = $next;
		}
		if ($open !== null) {
			yield [$open, str_repeat("\xff", $len)];
		}
	}

	/** @return \Generator<string> the smallest set of networks that covers the range */
	public static function cidrs(string $start, string $end): \Generator {
		$bits = strlen($start) * 8;
		while (true) {
			$len = $bits;
			while ($len > 0) {
				$m = Ip::mask($len - 1, $bits);
				if (($start & $m) !== $start || strcmp($start | ~$m, $end) > 0) {
					break;
				}
				$len--;
			}
			yield inet_ntop($start) . '/' . $len;
			$last = $start | ~Ip::mask($len, $bits);
			if (strcmp($last, $end) >= 0) {
				return;
			}
			$start = Ip::next($last);
		}
	}

	private function check(): void {
		$r = $this->rules->get();
		if (!$this->sources->hasCountries()) {
			throw new \InvalidArgumentException(L::t('Load the IP databases first'));
		}
		if (!$r['countries']) {
			throw new \InvalidArgumentException(L::t('Choose and save the countries first'));
		}
	}

	private function head(): string {
		$r = $this->rules->get();
		return '# GeoGuard, ' . gmdate('Y-m-d H:i') . " UTC\n# " . ($r['list'] === 'allow' ? 'Allowed: ' : 'Blocked: ') . implode(' ', $r['countries']) . "\n"
			. "# Countries from personal exceptions are open here: Nextcloud decides whom to let in.\n# Export this file again after the databases, rules or exceptions change.\n"
			. "# IP Geolocation by DB-IP (https://db-ip.com)\n";
	}

	private function nginx(): string {
		$this->check();
		$out = $this->head() . <<<'TXT'
#
# 1. Put this file into /etc/nginx/conf.d/ (http level).
# 2. Add this line to the server block of your cloud:
#        if ($geoguard_deny) { return 403; }
# 3. nginx -t && systemctl reload nginx
# To undo: remove the line from step 2 and repeat step 3.
#
# If there is a proxy in front of nginx, set up set_real_ip_from and real_ip_header first.
# The Let's Encrypt check (/.well-known/acme-challenge/) stays open.

geo $geoguard_geo {
    default 0;

TXT;
		foreach ([4, 16] as $len) {
			foreach ($this->denied($len) as [$a, $b]) {
				foreach (self::cidrs($a, $b) as $net) {
					$out .= "    $net 1;\n";
				}
			}
		}
		return $out . <<<'TXT'
}

map "$geoguard_geo$uri" $geoguard_deny {
    default 0;
    "~^1/\.well-known/acme-challenge/" 0;
    "~^1" 1;
}

TXT;
	}

	private function nftables(): string {
		$this->check();
		$out = $this->head() . <<<'TXT'
#
# Check:    nft -c -f geoguard.nft
# Load:     nft -f geoguard.nft
# Undo:     nft delete table inet geoguard
#
# Only port 443 is closed. Port 80 stays open for the Let's Encrypt check.
# Works on this server only. It is gone after a reboot unless you include the file in nftables.conf.

table inet geoguard
delete table inet geoguard
table inet geoguard {

TXT;
		foreach ([4 => ['deny4', 'ipv4_addr'], 16 => ['deny6', 'ipv6_addr']] as $len => [$name, $type]) {
			$out .= "    set $name {\n        type $type\n        flags interval\n";
			$items = '';
			foreach ($this->denied($len) as [$a, $b]) {
				$items .= '            ' . inet_ntop($a) . ($a === $b ? '' : '-' . inet_ntop($b)) . ",\n";
			}
			$out .= ($items === '' ? '' : "        elements = {\n$items        }\n") . "    }\n";
		}
		return $out . <<<'TXT'
    chain input {
        type filter hook input priority -10; policy accept;
        ct state established,related accept
        tcp dport 443 ip saddr @deny4 drop
        udp dport 443 ip saddr @deny4 drop
        tcp dport 443 ip6 saddr @deny6 drop
        udp dport 443 ip6 saddr @deny6 drop
    }
}

TXT;
	}

	private function fail2ban(): string {
		$log = $this->config->getSystemValueString('logfile') ?: $this->config->getSystemValueString('datadirectory') . '/nextcloud.log';
		$level = (int)$this->config->getSystemValue('loglevel', 2);
		return ($level > 2 ? "# WARNING: loglevel = $level, denied requests are not logged. Set loglevel to 2 or less.\n" : '')
			. "# GeoGuard for fail2ban: two files.\n# Check: fail2ban-regex $log /etc/fail2ban/filter.d/geoguard.conf\n# To undo: delete both files and run fail2ban-client reload\n\n"
			. "# ===== /etc/fail2ban/filter.d/geoguard.conf =====\n[Definition]\n"
			. 'failregex = ^.*"message":"GeoGuard: access denied for <ADDR> \([A-Z?]{1,2}\), reason (?:ban|trap|tor|hosting),' . "\n"
			. 'datepattern = ,?\s*"time"\s*:\s*"%%Y-%%m-%%d[T ]%%H:%%M:%%S(%%z)?"' . "\n\n"
			. "# ===== /etc/fail2ban/jail.d/geoguard.local =====\n[geoguard]\nenabled = true\nport = 80,443\nprotocol = tcp\nfilter = geoguard\nlogpath = $log\n"
			. "# Repeats from one address are logged once in 10 minutes\nmaxretry = 1\nfindtime = 3600\nbantime = 86400\n"
			. 'ignoreip = 127.0.0.1/8 ::1 ' . implode(' ', array_column(array_filter($this->rules->get()['exceptions'], fn ($e) => $e['type'] === 'net' && $e['until'] === null), 'value')) . "\n";
	}
}
