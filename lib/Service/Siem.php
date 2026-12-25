<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCA\GeoGuard\AppInfo\Application;
use OCP\IAppConfig;

/** Sends journal rows to a syslog collector (RFC 5424). Runs from cron, so requests never wait for it. */
class Siem {
	private const NAMES = ['deny' => 'Access denied', 'would' => 'Access would be denied', 'login' => 'Login', 'fail' => 'Login failed', 'fail_old' => 'Login failed', 'config' => 'Settings changed', 'alert' => 'Suspicious login', 'logout' => 'Session closed', 'test' => 'Test message'];
	private const SEVERITY = ['deny' => 6, 'alert' => 8, 'logout' => 7, 'fail' => 5, 'config' => 5];

	public function __construct(
		private IAppConfig $config,
		private Rules $rules,
		private Journal $journal,
	) {
	}

	/** @return array{last: int, time: int, error: string} */
	public function state(): array {
		return array_replace(['last' => 0, 'time' => 0, 'error' => ''], $this->config->getValueArray(Application::ID, 'siem_state', []));
	}

	private function save(array $s): void {
		$this->config->setValueArray(Application::ID, 'siem_state', $s + $this->state());
	}

	/** Old events are not sent when the export is switched on */
	public function startFromNow(): void {
		$this->save(['last' => $this->journal->lastId(), 'error' => '']);
	}

	public function flush(): void {
		$c = $this->rules->get()['siem'];
		if (!$c['on']) {
			return;
		}
		$last = $this->state()['last'];
		try {
			for ($i = 0; $i < 20; $i++) {
				$rows = $this->journal->after($last, 500);
				if (!$rows) {
					break;
				}
				$this->send($c, array_map(fn (array $r) => $this->line($r, $c['format']), $rows));
				$last = (int)end($rows)['id'];
				$this->save(['last' => $last, 'time' => time(), 'error' => '']);
			}
		} catch (\Exception $e) {
			// The position is kept, the rows go out next time
			$this->save(['error' => $e->getMessage()]);
		}
	}

	public function test(): void {
		$c = $this->rules->get()['siem'];
		if ($c['host'] === '') {
			throw new \InvalidArgumentException(L::t('Save the address of the SIEM server first'));
		}
		$this->send($c, [$this->line(['id' => 0, 'last_ts' => time(), 'ip' => '192.0.2.1', 'country' => null, 'account' => 'u:', 'surface' => 'admin', 'reason' => 'test', 'action' => 'test', 'code' => '', 'detail' => ''], $c['format'])]);
		$this->save(['time' => time(), 'error' => '']);
	}

	public function line(array $r, string $format): string {
		$action = $r['action'];
		$name = self::NAMES[$action] ?? $action;
		$sev = self::SEVERITY[$action] ?? 3;
		$user = substr((string)$r['account'], 2);
		if ($format === 'json') {
			$msg = json_encode(['event' => $action, 'reason' => $r['reason'], 'src_ip' => $r['ip'], 'country' => $r['country'], 'user' => $user, 'surface' => $r['surface'], 'code' => $r['code'], 'detail' => $r['detail']], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
		} else {
			$x = fn ($v) => str_replace(['\\', '=', "\r", "\n"], ['\\\\', '\\=', ' ', ' '], (string)$v);
			$ext = ['rt' => (int)$r['last_ts'] * 1000, 'act' => $action, 'reason' => $r['reason'], 'suser' => $user, 'cs1Label' => 'country', 'cs1' => $r['country'] ?? '', 'cs2Label' => 'surface', 'cs2' => $r['surface'], 'externalId' => $r['id'], 'msg' => mb_strcut((string)$r['detail'], 0, 900)];
			if (Ip::pack((string)$r['ip']) !== null) {
				$ext = [(str_contains($r['ip'], ':') ? 'c6a2' : 'src') => $r['ip']] + $ext + (str_contains($r['ip'], ':') ? ['c6a2Label' => 'Source IPv6 Address'] : []);
			}
			$msg = 'CEF:0|GeoGuard|Nextcloud|0.3.0|' . $r['reason'] . '|' . $name . '|' . $sev . '|' . implode(' ', array_map(fn ($k, $v) => $k . '=' . $x($v), array_keys($ext), $ext));
		}
		// Facility 10 is authpriv; severity 4 is a warning, 6 is informational
		$pri = 80 + ($sev >= 6 ? 4 : 6);
		$host = preg_replace('/[^\x21-\x7e]/', '', (string)gethostname()) ?: '-';
		return "<$pri>1 " . gmdate('Y-m-d\TH:i:s\Z', (int)$r['last_ts']) . " $host geoguard - " . $r['reason'] . ' - ' . $msg;
	}

	/** @param string[] $lines */
	private function send(array $c, array $lines): void {
		$host = str_contains($c['host'], ':') ? '[' . $c['host'] . ']' : $c['host'];
		$s = @stream_socket_client("{$c['proto']}://$host:{$c['port']}", $errno, $err, 5);
		if ($s === false) {
			throw new \RuntimeException(L::t('No connection to %s', ["{$c['host']}:{$c['port']}" . ($err ? " ($err)" : '')]));
		}
		stream_set_timeout($s, 5);
		try {
			foreach ($lines as $line) {
				$data = $c['proto'] === 'udp' ? $line : $line . "\n";
				while ($data !== '') {
					$n = @fwrite($s, $data);
					if (!$n) {
						throw new \RuntimeException(L::t('%s does not accept data', ["{$c['host']}:{$c['port']}"]));
					}
					$data = $c['proto'] === 'udp' ? '' : substr($data, $n);
				}
			}
		} finally {
			fclose($s);
		}
	}
}
