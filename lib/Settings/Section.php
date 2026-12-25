<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Settings;

use OCA\GeoGuard\AppInfo\Application;
use OCP\IURLGenerator;
use OCP\Settings\IIconSection;

class Section implements IIconSection {
	public function __construct(
		private IURLGenerator $url,
	) {
	}

	public function getID(): string {
		return Application::ID;
	}

	public function getName(): string {
		return 'GeoGuard';
	}

	public function getPriority(): int {
		return 12;
	}

	public function getIcon(): string {
		return $this->url->imagePath(Application::ID, 'app-dark.svg');
	}
}
