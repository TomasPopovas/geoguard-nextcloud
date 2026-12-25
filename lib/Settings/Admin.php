<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Settings;

use OCA\GeoGuard\AppInfo\Application;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\IURLGenerator;
use OCP\L10N\IFactory;
use OCP\Settings\ISettings;
use OCP\Util;

class Admin implements ISettings {
	public function __construct(
		private IURLGenerator $url,
		private IFactory $languages,
	) {
	}

	public function getForm(): TemplateResponse {
		Util::addScript(Application::ID, 'admin');
		Util::addStyle(Application::ID, 'admin');
		return new TemplateResponse(Application::ID, 'admin', [
			'api' => $this->url->linkToRoute('geoguard.admin.state'),
			'lang' => $this->languages->get(Application::ID)->getLanguageCode(),
		], TemplateResponse::RENDER_AS_BLANK);
	}

	public function getSection(): string {
		return Application::ID;
	}

	public function getPriority(): int {
		return 10;
	}
}
