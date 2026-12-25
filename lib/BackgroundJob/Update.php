<?php

declare(strict_types=1);

namespace OCA\GeoGuard\BackgroundJob;

use OCA\GeoGuard\Service\Rules;
use OCA\GeoGuard\Service\Sources;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\TimedJob;

/** Hourly: refreshes only the databases whose time has come. */
class Update extends TimedJob {
	public function __construct(
		ITimeFactory $time,
		private Sources $sources,
		private Rules $rules,
	) {
		parent::__construct($time);
		$this->setInterval(3600);
		$this->setAllowParallelRuns(false);
	}

	protected function run($argument): void {
		$rules = $this->rules->get();
		if ($rules['mode'] === 'off') {
			return;
		}
		$now = $this->time->getTime();
		foreach ($this->sources->status() as $id => $s) {
			if (in_array($id, Sources::COUNTRY_IDS, true) && !in_array($id, $rules['use'], true)) {
				continue;
			}
			$due = match ($id) {
				'dbip' => $s['version'] !== gmdate('Y-m', $now) && $s['tried'] < $now - 6 * 3600,
				'rir' => $s['time'] < $now - 23 * 3600 && $s['tried'] < $now - 6 * 3600,
				'custom' => $rules['customUrl'] !== '' && $s['time'] < $now - 7 * 86400 && $s['tried'] < $now - 6 * 3600,
				'tor' => $rules['tor'],
				'hosting' => $rules['hosting'] && $s['time'] < $now - 23 * 3600 && $s['tried'] < $now - 6 * 3600,
				default => false,
			};
			if ($due) {
				try {
					$this->sources->update($id);
				} catch (\Exception) {
					// Already in the log and on the settings page
				}
			}
		}
	}
}
