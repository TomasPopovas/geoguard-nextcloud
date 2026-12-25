<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Middleware;

use OCA\GeoGuard\Service\Guard;
use OCP\AppFramework\Middleware;

/** Runs before every controller, when the person behind the request is already known. */
class PendingMiddleware extends Middleware {
	public function __construct(
		private Guard $guard,
	) {
	}

	public function beforeController($controller, $methodName) {
		$this->guard->settle();
	}
}
