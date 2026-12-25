<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCP\IConfig;
use OCP\IRequest;

/** Finds settings that make the visitor address wrong or easy to fake. */
class Proxy {
	public function __construct(
		private IConfig $config,
		private IRequest $request,
	) {
	}

	public function problem(): ?string {
		$trusted = $this->config->getSystemValue('trusted_proxies', []);
		foreach (is_array($trusted) ? $trusted : [] as $net) {
			$r = Ip::range((string)$net);
			if ($r !== null && $r[0] !== $r[1] && !Ip::isReserved($r[0]) && preg_match('~/(\d+)$~', (string)$net, $m) && (int)$m[1] < (strlen($r[0]) === 4 ? 16 : 32)) {
				return L::t('trusted_proxies contains a very large public network, %s. A visitor from it can fake an address.', [$net]);
			}
		}
		$direct = Ip::pack((string)($this->request->server['REMOTE_ADDR'] ?? ''));
		$seen = Ip::pack($this->request->getRemoteAddress());
		if ($direct === null || $seen === null) {
			return null;
		}
		$forwarded = $this->request->getHeader('X-Forwarded-For') !== '';
		if ($forwarded && $direct === $seen) {
			return L::t('The request came through the proxy %s, which is not in trusted_proxies. Nextcloud sees the proxy instead of the visitor.', [inet_ntop($direct)]);
		}
		return null;
	}
}
