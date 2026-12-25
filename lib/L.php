<?php

declare(strict_types=1);

namespace OCA\GeoGuard;

use OCP\L10N\IFactory;
use OCP\Server;

/** Short way to a translated text. Without a language it is the language of the current person or browser. */
class L {
	/** @param array<string|int> $values for %s and %1$s */
	public static function t(string $text, array $values = [], ?string $lang = null): string {
		return Server::get(IFactory::class)->get('geoguard', $lang)->t($text, $values);
	}

	public static function country(string $code, ?string $lang = null): string {
		if ($code === '') {
			return self::t('unknown country', [], $lang);
		}
		$lang ??= Server::get(IFactory::class)->get('geoguard')->getLanguageCode();
		return class_exists(\Locale::class) ? (\Locale::getDisplayRegion('und_' . $code, $lang) ?: $code) : $code;
	}
}
