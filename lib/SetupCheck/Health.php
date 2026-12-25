<?php

declare(strict_types=1);

namespace OCA\GeoGuard\SetupCheck;

use OCA\GeoGuard\L;
use OCA\GeoGuard\Service\Proxy;
use OCA\GeoGuard\Service\Rules;
use OCA\GeoGuard\Service\Siem;
use OCA\GeoGuard\Service\Sources;
use OCP\SetupCheck\ISetupCheck;
use OCP\SetupCheck\SetupResult;

class Health implements ISetupCheck {
	public function __construct(
		private Rules $rules,
		private Sources $sources,
		private Proxy $proxy,
		private Siem $siem,
	) {
	}

	public function getName(): string {
		return 'GeoGuard';
	}

	public function getCategory(): string {
		return 'security';
	}

	public function run(): SetupResult {
		$mode = $this->rules->get()['mode'];
		if ($mode === 'off') {
			return SetupResult::info(L::t('GeoGuard is installed but turned off.'));
		}
		if (!$this->sources->hasCountries()) {
			return SetupResult::error(L::t('No IP databases: GeoGuard lets in every country.'));
		}
		if ($p = $this->proxy->problem()) {
			return SetupResult::error($p);
		}
		$old = [];
		foreach ($this->sources->status() as $id => $s) {
			if ($s['ready'] && in_array($id, $this->rules->get()['use'], true) && $s['time'] < time() - 45 * 86400) {
				$old[] = $id;
			}
		}
		$siem = $this->siem->state();
		if ($this->rules->get()['siem']['on'] && $siem['error'] !== '') {
			return SetupResult::warning(L::t('Events do not reach the SIEM: %s', [$siem['error']]));
		}
		if ($old) {
			return SetupResult::warning(L::t('IP databases not updated for more than 45 days: %s', [implode(', ', $old)]));
		}
		return SetupResult::success($mode === 'block' ? L::t('Blocking is on.') : L::t('Observe mode is on.'));
	}
}
