<?php

declare(strict_types=1);

namespace OCA\GeoGuard\BackgroundJob;

use OCA\GeoGuard\Service\Alerts;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\QueuedJob;

class NotifyJob extends QueuedJob {
	public function __construct(
		ITimeFactory $time,
		private Alerts $alerts,
	) {
		parent::__construct($time);
	}

	protected function run($argument): void {
		$this->alerts->deliver($argument);
	}
}
