<?php

declare(strict_types=1);

namespace OCA\GeoGuard\BackgroundJob;

use OCA\GeoGuard\Service\Alerts;
use OCA\GeoGuard\Service\Journal;
use OCA\GeoGuard\Service\Rules;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\IJob;
use OCP\BackgroundJob\TimedJob;

class Cleanup extends TimedJob {
	public function __construct(
		ITimeFactory $time,
		private Journal $journal,
		private Rules $rules,
		private Alerts $alerts,
	) {
		parent::__construct($time);
		$this->setInterval(86400);
		$this->setTimeSensitivity(IJob::TIME_INSENSITIVE);
	}

	protected function run($argument): void {
		$rules = $this->rules->get();
		$this->journal->cleanup($rules['keepDays']);
		if ($rules['digest'] && $rules['mode'] !== 'off') {
			$this->alerts->digest();
		}
	}
}
