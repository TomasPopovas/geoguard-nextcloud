<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Listener;

use OCA\GeoGuard\Service\Guard;
use OCP\Authentication\Events\AnyLoginFailedEvent;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\User\Events\BeforeUserLoggedInEvent;
use OCP\User\Events\UserLoggedInEvent;
use OCP\User\Events\UserLoggedInWithCookieEvent;
use Psr\Log\LoggerInterface;

/** @template-implements IEventListener<Event> */
class LoginListener implements IEventListener {
	public function __construct(
		private Guard $guard,
		private LoggerInterface $logger,
	) {
	}

	public function handle(Event $event): void {
		if (PHP_SAPI === 'cli') {
			return;
		}
		try {
			if ($event instanceof BeforeUserLoggedInEvent) {
				$this->guard->checkName($event->getUsername());
			} elseif ($event instanceof UserLoggedInEvent || $event instanceof UserLoggedInWithCookieEvent) {
				$this->guard->checkLogin($event->getUser()->getUID());
			} elseif ($event instanceof AnyLoginFailedEvent) {
				$this->guard->loginFailed($event->getLoginName());
			}
		} catch (\Throwable $e) {
			$this->logger->critical('GeoGuard login check failed', ['app' => 'geoguard', 'exception' => $e]);
		}
	}
}
