<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCA\GeoGuard\BackgroundJob\NotifyJob;
use OCP\BackgroundJob\IJobList;
use OCP\ICacheFactory;
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IURLGenerator;
use OCP\IUser;
use OCP\IUserManager;
use OCP\L10N\IFactory;
use OCP\Mail\IMailer;
use OCP\Notification\IManager;
use Psr\Log\LoggerInterface;

/** Tells the person and the administrators about suspicious sign-ins. */
class Alerts {
	/** The same alert about the same person is not repeated within this time */
	private const QUIET = 6 * 3600;

	public function __construct(
		private IJobList $jobs,
		private ICacheFactory $caches,
		private IGroupManager $groups,
		private IUserManager $users,
		private IManager $notifications,
		private IMailer $mailer,
		private IURLGenerator $url,
		private IConfig $config,
		private Journal $journal,
		private LoggerInterface $logger,
		private IFactory $languages,
	) {
	}

	/** Mail can be slow, so the request only queues the work */
	public function raise(string $kind, string $uid, string $ip, string $country, string $from): void {
		$cache = $this->caches->createDistributed('geoguard');
		$key = 'alert:' . hash('xxh128', "$kind|$uid|$country");
		if ($cache->get($key) !== null) {
			return;
		}
		$cache->set($key, 1, self::QUIET);
		$this->jobs->add(NotifyJob::class, ['kind' => $kind, 'uid' => $uid, 'ip' => $ip, 'country' => $country, 'from' => $from, 'time' => time()]);
	}

	/** @return array{0: string, 1: string} subject and text */
	public static function text(array $a, bool $own, ?string $lang): array {
		$where = [L::country($a['country'], $lang), $a['ip']];
		$who = $own ? [] : [$a['uid']];
		$next = $own ? L::t('If this was not you, change your password and tell the administrator.', [], $lang) : L::t('Contact the person and check that it was them.', [], $lang);
		if ($a['kind'] === 'travel') {
			$subject = L::t('Suspicious sign-in: travelled too fast', [], $lang);
			$text = $own
				? 'Your account was used from %1$s, address %2$s. Shortly before that it was used from %3$s. That trip is not possible in the time, though a VPN can look the same.'
				: 'The account %1$s was used from %2$s, address %3$s. Shortly before that it was used from %4$s. That trip is not possible in the time, though a VPN can look the same.';
			$values = [...$who, ...$where, L::country($a['from'], $lang)];
		} else {
			$subject = L::t('Sign-in from a new country', [], $lang);
			$text = $own
				? 'Your account was used from a new country: %1$s, address %2$s.'
				: 'The account %1$s was used from a new country: %2$s, address %3$s.';
			$values = [...$who, ...$where];
		}
		return [$subject, L::t($text, $values, $lang) . ' ' . $next];
	}

	public function deliver(array $a): void {
		$user = $this->users->get($a['uid']);
		$people = $this->admins();
		if ($user !== null) {
			$people[$user->getUID()] = $user;
		}
		foreach ($people as $person) {
			$own = $person->getUID() === $a['uid'];
			$n = $this->notifications->createNotification();
			$n->setApp('geoguard')->setUser($person->getUID())->setDateTime((new \DateTime())->setTimestamp($a['time']))
				->setObject('alert', substr(hash('sha256', json_encode($a)), 0, 32))->setSubject($a['kind'], $a + ['own' => $own]);
			$this->notifications->notify($n);
			$lang = $this->languages->getUserLanguage($person);
			[$subject, $text] = self::text($a, $own, $lang);
			$this->mail($person, $subject, $text . "\n" . L::t('Time: %s', [$this->localTime($a['time'])], $lang));
		}
	}

	private function localTime(int $ts): string {
		$tz = $this->config->getSystemValueString('default_timezone', 'UTC');
		try {
			return (new \DateTimeImmutable('@' . $ts))->setTimezone(new \DateTimeZone($tz))->format('Y-m-d H:i') . " ($tz)";
		} catch (\Exception) {
			return gmdate('Y-m-d H:i', $ts) . ' (UTC)';
		}
	}

	/** @return array<string, IUser> */
	private function admins(): array {
		$out = [];
		foreach ($this->groups->get('admin')?->getUsers() ?? [] as $u) {
			if ($u->isEnabled()) {
				$out[$u->getUID()] = $u;
			}
		}
		return array_slice($out, 0, 50, true);
	}

	private function mail(IUser $to, string $subject, string $text): void {
		$address = $to->getEMailAddress();
		if (!$address) {
			return;
		}
		try {
			$t = $this->mailer->createEMailTemplate('geoguard.alert');
			$t->setSubject($subject);
			$t->addHeader();
			$t->addHeading($subject);
			foreach (explode("\n", $text) as $line) {
				$t->addBodyText(htmlspecialchars($line), $line);
			}
			$t->addFooter();
			$m = $this->mailer->createMessage();
			$m->setTo([$address => $to->getDisplayName()]);
			$m->useTemplate($t);
			$this->mailer->send($m);
		} catch (\Exception $e) {
			$this->logger->warning('GeoGuard: mail not sent', ['app' => 'geoguard', 'exception' => $e]);
		}
	}

	/** Weekly summary for administrators; called every day */
	public function digest(): void {
		$last = (int)$this->config->getAppValue('geoguard', 'digest_ts', '0');
		if ($last > time() - 7 * 86400 + 7200) {
			return;
		}
		$this->config->setAppValue('geoguard', 'digest_ts', (string)time());
		$s = $this->journal->stats(time() - 7 * 86400);
		$bans = count($this->journal->bans());
		$link = $this->url->linkToRouteAbsolute('settings.AdminSettings.index', ['section' => 'geoguard']);
		foreach ($this->admins() as $a) {
			$lang = $this->languages->getUserLanguage($a);
			$lines = [
				L::t('Requests denied: %s', [$s['deny']], $lang),
				L::t('Recommendations to block: %s', [$s['would']], $lang),
				L::t('Sign-in warnings: %s', [$s['alert']], $lang),
				L::t('Wrong passwords: %s', [$s['fail']], $lang),
				L::t('Addresses banned now: %s', [$bans], $lang),
			];
			$top = [];
			foreach ((array)$s['countries'] as $cc => $n) {
				$top[] = L::country((string)$cc, $lang) . ': ' . $n;
			}
			if ($top) {
				$lines[] = L::t('By country: %s', [implode(', ', $top)], $lang);
			}
			$lines[] = L::t('Journal: %s', [$link], $lang);
			$this->mail($a, L::t('GeoGuard: weekly summary', [], $lang), implode("\n", $lines));
		}
	}
}
