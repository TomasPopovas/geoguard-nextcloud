<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCA\GeoGuard\AppInfo\Application;
use OCP\IAppConfig;

/** The saved settings, always complete and well formed. */
class Rules {
	public const SURFACES = ['web', 'dav', 'share', 'api', 'admin'];

	private ?array $rules = null;

	public function __construct(
		private IAppConfig $config,
	) {
	}

	public static function defaults(): array {
		return [
			'mode' => 'off',
			'list' => 'allow',
			'countries' => [],
			'unknownAllow' => true,
			'surfaces' => array_fill_keys(self::SURFACES, 'list'),
			'exceptions' => array_map(
				fn (string $net) => ['type' => 'net', 'value' => $net, 'countries' => [], 'until' => null, 'note' => 'Local network'],
				['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'],
			),
			'use' => Sources::COUNTRY_IDS,
			'policy' => 'priority',
			'tor' => false,
			'autoban' => ['on' => false, 'attempts' => 10, 'minutes' => 10, 'hours' => 24, 'repeatHours' => 168],
			'traps' => ['on' => false, 'names' => ['admin', 'administrator', 'root', 'test', 'user', 'guest']],
			'keepDays' => 180,
			'hosting' => false,
			'newCountry' => false,
			'travel' => ['on' => false, 'action' => 'notify'],
			'bindSession' => false,
			'schedule' => ['on' => false, 'tz' => 'UTC', 'rows' => []],
			'siem' => ['on' => false, 'host' => '', 'port' => 514, 'proto' => 'udp', 'format' => 'cef'],
			'digest' => false,
			'customUrl' => '',
		];
	}

	public function get(): array {
		return $this->rules ??= array_replace(self::defaults(), $this->config->getValueArray(Application::ID, 'rules', []));
	}

	public function set(array $rules): void {
		$this->config->setValueArray(Application::ID, 'rules', $rules);
		$this->rules = $rules;
	}

	/**
	 * Checks what came from the form or occ.
	 *
	 * @throws \InvalidArgumentException with a message for the administrator
	 */
	public static function clean(array $in): array {
		$out = self::defaults();
		$pick = function (string $key, array $allowed) use ($in, &$out): void {
			if (isset($in[$key])) {
				if (!in_array($in[$key], $allowed, true)) {
					throw new \InvalidArgumentException(L::t('Invalid value: %s', [$key]));
				}
				$out[$key] = $in[$key];
			}
		};
		$pick('mode', ['off', 'observe', 'block']);
		$pick('list', ['allow', 'deny']);
		$pick('policy', ['priority', 'majority', 'strict']);
		$out['countries'] = self::countries($in['countries'] ?? []);
		$out['use'] = array_values(array_intersect(Sources::COUNTRY_IDS, (array)($in['use'] ?? Sources::COUNTRY_IDS)));
		if (!$out['use']) {
			throw new \InvalidArgumentException(L::t('Select at least one IP database'));
		}
		$out['unknownAllow'] = (bool)($in['unknownAllow'] ?? true);
		$out['tor'] = (bool)($in['tor'] ?? false);
		foreach (self::SURFACES as $s) {
			$out['surfaces'][$s] = ($in['surfaces'][$s] ?? 'list') === 'nets' ? 'nets' : 'list';
		}
		$out['exceptions'] = [];
		foreach (array_values((array)($in['exceptions'] ?? [])) as $e) {
			$out['exceptions'][] = self::exception((array)$e);
		}
		$ab = (array)($in['autoban'] ?? []);
		foreach (['hosting', 'newCountry', 'bindSession', 'digest'] as $k) {
			$out[$k] = (bool)($in[$k] ?? false);
		}
		$out['travel'] = ['on' => (bool)($in['travel']['on'] ?? false), 'action' => ($in['travel']['action'] ?? '') === 'deny' ? 'deny' : 'notify'];
		$out['schedule'] = self::schedule((array)($in['schedule'] ?? []));
		$out['siem'] = self::siem((array)($in['siem'] ?? []));
		$out['autoban'] = [
			'on' => (bool)($ab['on'] ?? false),
			'attempts' => self::int($ab['attempts'] ?? 10, 3, 1000, L::t('Wrong passwords')),
			'minutes' => self::int($ab['minutes'] ?? 10, 1, 1440, L::t('Within minutes')),
			'hours' => self::int($ab['hours'] ?? 24, 1, 8760, L::t('Ban for hours')),
			'repeatHours' => self::int($ab['repeatHours'] ?? 168, 1, 8760, L::t('Repeat ban, hours')),
		];
		$names = array_map(fn ($n) => mb_strtolower(trim((string)$n)), (array)($in['traps']['names'] ?? []));
		$out['traps'] = [
			'on' => (bool)($in['traps']['on'] ?? false),
			'names' => array_slice(array_values(array_unique(array_filter($names, fn ($n) => $n !== '' && mb_strlen($n) <= 64))), 0, 100),
		];
		$out['keepDays'] = self::int($in['keepDays'] ?? 180, 1, 3650, L::t('Keep the journal, days'));
		$url = trim((string)($in['customUrl'] ?? ''));
		if ($url !== '' && (!filter_var($url, FILTER_VALIDATE_URL) || !str_starts_with(strtolower($url), 'https://'))) {
			throw new \InvalidArgumentException(L::t('The link must start with https://'));
		}
		$out['customUrl'] = $url;
		if ($out['mode'] === 'block' && $out['list'] === 'allow' && !$out['countries']) {
			throw new \InvalidArgumentException(L::t('Choose at least one allowed country, otherwise blocking would close the server to everyone'));
		}
		return $out;
	}

	private static function exception(array $e): array {
		$type = $e['type'] ?? '';
		$value = trim((string)($e['value'] ?? ''));
		$until = ($e['until'] ?? null) ?: null;
		if ($until !== null) {
			$d = \DateTimeImmutable::createFromFormat('!Y-m-d', (string)$until);
			if (!$d || $d->format('Y-m-d') !== $until) {
				throw new \InvalidArgumentException(L::t('Invalid date in the exception: %s', [$value]));
			}
		}
		if ($type === 'net') {
			$range = Ip::range($value);
			if ($range === null) {
				throw new \InvalidArgumentException(L::t('Invalid address or network: %s', [$value]));
			}
			if (preg_match('~/[0-7]$~', $value) && !Ip::isReserved($range[0])) {
				throw new \InvalidArgumentException(L::t('The network is too large for an exception: %s', [$value]));
			}
			$countries = [];
		} elseif ($type === 'user' || $type === 'group') {
			$countries = self::countries($e['countries'] ?? []);
			if ($value === '' || !$countries) {
				throw new \InvalidArgumentException(L::t('An exception for a person or group needs a name and a country'));
			}
		} else {
			throw new \InvalidArgumentException(L::t('Invalid value: %s', ['type']));
		}
		return ['type' => $type, 'value' => $value, 'countries' => $countries, 'until' => $until, 'note' => mb_substr(trim((string)($e['note'] ?? '')), 0, 200)];
	}

	private static function schedule(array $s): array {
		$tz = (string)($s['tz'] ?? 'UTC');
		if (!in_array($tz, \DateTimeZone::listIdentifiers(), true)) {
			throw new \InvalidArgumentException(L::t('Unknown time zone: %s', [$tz]));
		}
		$rows = [];
		foreach (array_values((array)($s['rows'] ?? [])) as $r) {
			$group = trim((string)($r['group'] ?? ''));
			$days = array_values(array_unique(array_map('intval', (array)($r['days'] ?? []))));
			sort($days);
			$from = (string)($r['from'] ?? '');
			$to = (string)($r['to'] ?? '');
			$time = '/^([01]\d|2[0-3]):[0-5]\d$/';
			if ($group === '' || !$days || $days[0] < 1 || end($days) > 7 || !preg_match($time, $from) || !preg_match($time, $to) || $from === $to) {
				throw new \InvalidArgumentException(L::t('A schedule needs a group, days, and different start and end hours'));
			}
			$rows[] = compact('group', 'days', 'from', 'to');
		}
		return ['on' => (bool)($s['on'] ?? false), 'tz' => $tz, 'rows' => $rows];
	}

	private static function siem(array $s): array {
		$out = [
			'on' => (bool)($s['on'] ?? false),
			'host' => trim((string)($s['host'] ?? '')),
			'port' => self::int($s['port'] ?? 514, 1, 65535, L::t('Port')),
			'proto' => in_array($s['proto'] ?? '', ['tcp', 'tls'], true) ? $s['proto'] : 'udp',
			'format' => ($s['format'] ?? '') === 'json' ? 'json' : 'cef',
		];
		if ($out['host'] !== '' && !filter_var($out['host'], FILTER_VALIDATE_IP) && !filter_var($out['host'], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
			throw new \InvalidArgumentException(L::t('Invalid SIEM server address'));
		}
		if ($out['on'] && $out['host'] === '') {
			throw new \InvalidArgumentException(L::t('Save the address of the SIEM server first'));
		}
		return $out;
	}

	private static function countries(mixed $list): array {
		$out = [];
		foreach ((array)$list as $cc) {
			if (!is_string($cc) || !preg_match('/^[A-Z]{2}$/', $cc)) {
				throw new \InvalidArgumentException(L::t('Invalid value: %s', [is_string($cc) ? $cc : '?']));
			}
			$out[$cc] = $cc;
		}
		sort($out);
		return $out;
	}

	private static function int(mixed $v, int $min, int $max, string $what): int {
		if (!is_numeric($v) || (int)$v < $min || (int)$v > $max) {
			throw new \InvalidArgumentException(L::t('Invalid value for "%1$s": allowed from %2$s to %3$s', [$what, $min, $max]));
		}
		return (int)$v;
	}
}
