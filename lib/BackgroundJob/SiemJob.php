<?php

declare(strict_types=1);

namespace OCA\GeoGuard\BackgroundJob;

use OCA\GeoGuard\Service\Siem;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\TimedJob;

/** Runs with every cron call */
class SiemJob extends TimedJob {
	public function __construct(
		ITimeFactory $time,
		private Siem $siem,
	) {
		parent::__construct($time);
		$this->setInterval(60);
		$this->setAllowParallelRuns(false);
	}

	protected function run($argument): void {
		$this->siem->flush();
	}
}
