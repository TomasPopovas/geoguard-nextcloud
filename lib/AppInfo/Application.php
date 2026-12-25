<?php

declare(strict_types=1);

namespace OCA\GeoGuard\AppInfo;

use OCA\GeoGuard\Listener\LoginListener;
use OCA\GeoGuard\Middleware\PendingMiddleware;
use OCA\GeoGuard\Notification\Notifier;
use OCA\GeoGuard\Service\Guard;
use OCA\GeoGuard\SetupCheck\Health;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\Authentication\Events\AnyLoginFailedEvent;
use OCP\User\Events\BeforeUserLoggedInEvent;
use OCP\User\Events\UserLoggedInEvent;
use OCP\User\Events\UserLoggedInWithCookieEvent;
use Psr\Log\LoggerInterface;

class Application extends App implements IBootstrap {
	public const ID = 'geoguard';

	public function __construct() {
		parent::__construct(self::ID);
	}

	public function register(IRegistrationContext $context): void {
		foreach ([BeforeUserLoggedInEvent::class, UserLoggedInEvent::class, UserLoggedInWithCookieEvent::class, AnyLoginFailedEvent::class] as $event) {
			$context->registerEventListener($event, LoginListener::class);
		}
		$context->registerMiddleware(PendingMiddleware::class, true);
		$context->registerNotifierService(Notifier::class);
		$context->registerSetupCheck(Health::class);
	}

	public function boot(IBootContext $context): void {
		if (PHP_SAPI === 'cli') {
			return;
		}
		// A fault in this app must not take the whole server down, so it is logged and the request goes on.
		try {
			$context->getServerContainer()->get(Guard::class)->checkRequest();
		} catch (\Throwable $e) {
			$context->getServerContainer()->get(LoggerInterface::class)->critical('GeoGuard check failed, request let through', ['app' => self::ID, 'exception' => $e]);
		}
	}
}
