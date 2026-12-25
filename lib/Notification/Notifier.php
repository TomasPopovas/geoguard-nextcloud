<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Notification;

use OCA\GeoGuard\Service\Alerts;
use OCP\IURLGenerator;
use OCP\Notification\INotification;
use OCP\Notification\INotifier;
use OCP\Notification\UnknownNotificationException;

class Notifier implements INotifier {
	public function __construct(
		private IURLGenerator $url,
	) {
	}

	public function getID(): string {
		return 'geoguard';
	}

	public function getName(): string {
		return 'GeoGuard';
	}

	public function prepare(INotification $notification, string $languageCode): INotification {
		if ($notification->getApp() !== 'geoguard' || !in_array($notification->getSubject(), ['travel', 'newcountry'], true)) {
			throw new UnknownNotificationException();
		}
		$p = $notification->getSubjectParameters();
		[$subject, $text] = Alerts::text($p, (bool)$p['own'], $languageCode);
		return $notification->setParsedSubject($subject)->setParsedMessage($text)
			->setIcon($this->url->getAbsoluteURL($this->url->imagePath('geoguard', 'app-dark.svg')));
	}
}
