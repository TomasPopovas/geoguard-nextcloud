<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\L;
use OCP\App\IAppManager;
use OCP\IGroupManager;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserManager;

/** Decides about a request and stops it. */
class Guard {
	/** Pages that an anonymous visitor needs to sign in */
	private const LOGIN_PATHS = ['/login', '/csrftoken', '/apps/theming', '/js', '/css', '/apps/user_saml', '/apps/user_oidc', '/apps/twofactor_'];

	/** Set when the country is closed but an exception may apply to the person who is signing in */
	private bool $pending = false;

	public function __construct(
		private Rules $rules,
		private Sources $sources,
		private Journal $journal,
		private IRequest $request,
		private ISession $session,
		private IUserManager $users,
		private IGroupManager $groups,
		private IAppManager $apps,
		private Presence $presence,
		private Alerts $alerts,
	) {
	}

	/** First check of every web request, before anybody is signed in */
	public function checkRequest(): void {
		if ($this->rules->get()['mode'] === 'off') {
			return;
		}
		$ip = $this->packedIp();
		$surface = $this->surface();
		$uid = $this->session->get('user_id');
		$uid = is_string($uid) && $uid !== '' ? $uid : null;
		if ($uid !== null && !$this->sameCountry($ip, $uid, $surface)) {
			$uid = null;
		}
		$v = $this->verdict($ip, $surface, $uid);
		if ($v['allow']) {
			if ($uid !== null) {
				$this->position($uid, $v, $surface, false);
			}
			return;
		}
		if ($uid === null && $v['personal'] && $this->mayStillSignIn($surface)) {
			$this->pending = true;
			return;
		}
		$this->refuse($v, $surface, $uid);
	}

	/** Second check for a request that checkRequest() let through until the person is known */
	public function settle(): void {
		if (!$this->pending) {
			return;
		}
		$uid = $this->session->get('user_id');
		$uid = is_string($uid) && $uid !== '' ? $uid : null;
		$surface = $this->surface();
		if ($uid === null && $this->isLoginPath()) {
			return;
		}
		$v = $this->verdict($this->packedIp(), $surface, $uid);
		if (!$v['allow']) {
			$this->pending = false;
			$this->refuse($v, $surface, $uid);
		}
	}

	/** Check at the moment of a successful sign-in */
	public function checkLogin(string $uid): void {
		if ($this->rules->get()['mode'] === 'off') {
			return;
		}
		$surface = $this->surface();
		$v = $this->verdict($this->packedIp(), $surface, $uid);
		if (!$v['allow']) {
			$this->refuse($v, $surface, $uid, true);
			return;
		}
		if ($v['reason'] !== 'trusted' && $v['country'] !== null) {
			$this->session->set('geoguard_cc', $v['country']);
		}
		$this->position($uid, $v, $surface, true);
		$this->journal->login($this->request->getRemoteAddress(), $v['country'], $uid, $surface);
	}

	/** Somebody tries a login name; nothing is known about the password yet */
	public function checkName(string $name): void {
		$rules = $this->rules->get();
		if ($rules['mode'] === 'off') {
			return;
		}
		$ip = $this->packedIp();
		$uid = $this->resolve($name);
		if ($uid !== null) {
			// Refusing here, before the password check, tells an outsider nothing about the password
			$surface = $this->surface();
			$v = $this->verdict($ip, $surface, $uid);
			// The schedule is told only to those who know the password, see checkLogin()
			if (!$v['allow'] && $v['reason'] !== 'schedule') {
				$this->refuse($v, $surface, $uid);
			}
			return;
		}
		if (!$rules['traps']['on'] || !in_array(mb_strtolower(trim($name)), $rules['traps']['names'], true) || $ip === null || $this->isTrusted($ip)) {
			return;
		}
		if ($rules['mode'] === 'block') {
			$this->journal->ban(Ip::banKey($ip), 'trap', $rules['autoban']['hours'], $rules['autoban']['repeatHours']);
		}
		$this->refuse(['reason' => 'trap', 'country' => $this->sources->country($ip)], $this->surface(), null);
	}

	/** Account for a typed login name; null when only the directory (LDAP) can tell */
	private function resolve(string $name): ?string {
		$user = $this->users->get($name);
		if ($user === null && str_contains($name, '@')) {
			$found = $this->users->getByEmail($name);
			$user = count($found) === 1 ? reset($found) : null;
		}
		return $user?->getUID();
	}

	public function loginFailed(string $name): void {
		$rules = $this->rules->get();
		$ip = $this->packedIp();
		if ($rules['mode'] === 'off' || $ip === null) {
			return;
		}
		$key = Ip::banKey($ip);
		$country = $this->sources->country($ip);
		// An unknown name is not stored: people sometimes type the password there
		$this->journal->add('fail', 'password', inet_ntop($ip), $country, $this->users->userExists($name) ? $name : null, $this->surface(), $key);
		$ab = $rules['autoban'];
		if (!$ab['on'] || $this->isTrusted($ip) || $this->journal->failures($key, time() - $ab['minutes'] * 60) < $ab['attempts']) {
			return;
		}
		if ($rules['mode'] === 'block') {
			$this->journal->ban($key, 'password', $ab['hours'], $ab['repeatHours']);
		}
		$this->refuse(['reason' => 'ban', 'country' => $country], $this->surface(), null);
	}

	/**
	 * @return array{allow: bool, reason: string, country: ?string, personal: bool}
	 *         personal: an exception for some user or group exists for this country
	 */
	public function verdict(?string $ip, string $surface, ?string $uid, ?array $rules = null, bool $bans = true): array {
		$rules ??= $this->rules->get();
		$out = fn (bool $allow, string $reason, ?string $country = null, bool $personal = false) => compact('allow', 'reason', 'country', 'personal');
		if ($ip !== null) {
			if (Ip::isLoopback($ip) || $this->isTrusted($ip, $rules)) {
				return $out(true, 'trusted');
			}
			if ($bans && $this->journal->isBanned(Ip::banKey($ip))) {
				return $out(false, 'ban', $this->sources->country($ip, $rules));
			}
			if ($rules['tor'] && $this->sources->isTor($ip)) {
				return $out(false, 'tor', $this->sources->country($ip, $rules));
			}
		}
		$country = $ip === null ? null : $this->sources->country($ip, $rules);
		if ($ip !== null && $rules['hosting'] && $this->sources->isHosting($ip)) {
			return $out(false, 'hosting', $country);
		}
		if ($uid !== null && !$this->onSchedule($uid, $rules['schedule'])) {
			return $out(false, 'schedule', $country);
		}
		if ($rules['surfaces'][$surface] === 'nets') {
			return $out(false, 'network', $country);
		}
		// Without any database nobody can be judged, and closing the server would help no one
		if (!$this->sources->hasCountries($rules)) {
			return $out(true, 'nodb');
		}
		if ($country === null) {
			return $out($rules['unknownAllow'], 'unknown');
		}
		if (in_array($country, $rules['countries'], true) === ($rules['list'] === 'allow')) {
			return $out(true, 'country', $country);
		}
		$personal = false;
		$today = date('Y-m-d');
		$groups = null;
		foreach ($rules['exceptions'] as $e) {
			if ($e['type'] === 'net' || !in_array($country, $e['countries'], true) || ($e['until'] !== null && $e['until'] < $today)) {
				continue;
			}
			$personal = true;
			if ($uid === null) {
				break;
			}
			if ($e['type'] === 'user' ? $e['value'] === $uid : in_array($e['value'], $groups ??= $this->groupsOf($uid), true)) {
				return $out(true, 'exception', $country, true);
			}
		}
		return $out(false, 'country', $country, $personal);
	}

	public function isTrusted(string $ip, ?array $rules = null): bool {
		foreach (($rules ?? $this->rules->get())['exceptions'] as $e) {
			if ($e['type'] === 'net' && ($e['until'] === null || $e['until'] >= date('Y-m-d')) && Ip::in($ip, $e['value'])) {
				return true;
			}
		}
		return false;
	}

	/** Members of the listed groups work only inside their hours; everybody else is free */
	private function onSchedule(string $uid, array $schedule): bool {
		if (!$schedule['on'] || !$schedule['rows']) {
			return true;
		}
		$groups = $this->groupsOf($uid);
		$rows = array_filter($schedule['rows'], fn (array $r) => in_array($r['group'], $groups, true));
		return !$rows || self::inHours($rows, new \DateTimeImmutable('now', new \DateTimeZone($schedule['tz'])));
	}

	public static function inHours(array $rows, \DateTimeImmutable $now): bool {
		$time = $now->format('H:i');
		$day = (int)$now->format('N');
		$before = $day === 1 ? 7 : $day - 1;
		foreach ($rows as $r) {
			if ($r['from'] < $r['to']) {
				if (in_array($day, $r['days'], true) && $time >= $r['from'] && $time < $r['to']) {
					return true;
				}
			} elseif (in_array($day, $r['days'], true) && $time >= $r['from'] || in_array($before, $r['days'], true) && $time < $r['to']) {
				// A night shift belongs to the day on which it starts
				return true;
			}
		}
		return false;
	}

	/** Ends a session that moved to another country. Returns false when it was ended. */
	private function sameCountry(?string $ip, string $uid, string $surface): bool {
		$rules = $this->rules->get();
		if (!$rules['bindSession'] || $ip === null || Ip::isLoopback($ip) || $this->isTrusted($ip)) {
			return true;
		}
		$now = $this->sources->country($ip);
		$then = $this->session->get('geoguard_cc');
		if ($now === null || $now === $then) {
			return true;
		}
		$this->session->set('geoguard_cc', $now);
		if (!is_string($then)) {
			return true;
		}
		$block = $rules['mode'] === 'block';
		$this->journal->add($block ? 'logout' : 'would', 'session', inet_ntop($ip), $now, $uid, $surface, 'from=' . $then);
		if (!$block) {
			return true;
		}
		// Clients with an app password sign in again by themselves within the same request
		$this->apps->loadApps(['authentication']);
		\OCP\Server::get(\OCP\IUserSession::class)->logout();
		return false;
	}

	/** Remembers where the person works from and reports a new country or an impossible trip */
	private function position(string $uid, array $v, string $surface, bool $login): void {
		$cc = $v['country'];
		if ($cc === null || $v['reason'] === 'trusted' || $this->presence->isRecent($uid, $cc)) {
			return;
		}
		$rules = $this->rules->get();
		$seen = $this->presence->seen($uid);
		$ip = $this->request->getRemoteAddress();
		if ($seen && $rules['travel']['on'] && $v['reason'] !== 'exception' && ($from = Presence::impossible($seen, $cc, time())) !== null) {
			$deny = $rules['travel']['action'] === 'deny';
			$detail = 'from=' . $from;
			if ($deny) {
				$this->alerts->raise('travel', $uid, $ip, $cc, $from);
				$this->refuse(['reason' => 'travel', 'country' => $cc, 'detail' => $detail], $surface, $uid, $login);
			} else {
				$this->journal->add('alert', 'travel', $ip, $cc, $uid, $surface, $detail);
				$this->alerts->raise('travel', $uid, $ip, $cc, $from);
			}
		} elseif ($seen && $rules['newCountry'] && !isset($seen[$cc])) {
			$this->journal->add('alert', 'newcountry', $ip, $cc, $uid, $surface);
			$this->alerts->raise('newcountry', $uid, $ip, $cc, '');
		}
		$this->presence->touch($uid, $cc, isset($seen[$cc]));
	}

	private function groupsOf(string $uid): array {
		// Directory backends such as LDAP may load after this app
		$this->apps->loadApps(['authentication']);
		$user = $this->users->get($uid);
		return $user ? $this->groups->getUserGroupIds($user) : [];
	}

	public function packedIp(): ?string {
		return Ip::pack($this->request->getRemoteAddress());
	}

	public function surface(): string {
		$path = $this->path();
		switch (basename($this->request->getScriptName())) {
			case 'remote.php':
				// Public calendars and one-time links need no account
				return $this->under($path, ['/direct']) || str_starts_with($path, '/dav/public-') ? 'share' : 'dav';
			case 'public.php':
				return 'share';
			case 'v1.php':
			case 'v2.php':
				return 'api';
		}
		if ($this->under($path, ['/s', '/call', '/apps/files_sharing'])) {
			return 'share';
		}
		if ($this->under($path, ['/settings/admin', '/settings/apps', '/settings/users', '/apps/appstore', '/apps/geoguard'])) {
			return 'admin';
		}
		return 'web';
	}

	private function path(): string {
		try {
			return (string)$this->request->getPathInfo();
		} catch (\Exception) {
			return '';
		}
	}

	private function under(string $path, array $prefixes): bool {
		foreach ($prefixes as $p) {
			if ($path === $p || str_starts_with($path, str_ends_with($p, '_') ? $p : $p . '/')) {
				return true;
			}
		}
		return false;
	}

	private function isLoginPath(): bool {
		$path = $this->path();
		return $this->surface() === 'web' && ($path === '' || $path === '/' || $this->under($path, self::LOGIN_PATHS))
			|| $this->surface() === 'api' && $path === '/cloud/capabilities';
	}

	private function mayStillSignIn(string $surface): bool {
		// Sync clients answer to nothing before they sign in: anonymous DAV requests get 401 from the server.
		// Web and API requests are checked again in PendingMiddleware.
		return $surface !== 'share';
	}

	private function refuse(array $v, string $surface, ?string $uid, bool $logout = false): void {
		$ip = $this->packedIp();
		$observe = $this->rules->get()['mode'] !== 'block';
		$code = $this->journal->add($observe ? 'would' : 'deny', $v['reason'], $ip === null ? '?' : inet_ntop($ip), $v['country'], $uid, $surface, $v['detail'] ?? '');
		if ($observe) {
			return;
		}
		if ($logout) {
			// The session was opened a moment ago by this very request
			$session = \OCP\Server::get(\OCP\IUserSession::class);
			$user = $session->getUser();
			$session->logout();
			if ($user !== null && !is_dir($user->getHome() . '/files')) {
				// The server prepares the home folder at the first login, which has just been cut short
				\OCP\Server::get(\OCP\IConfig::class)->deleteUserValue($user->getUID(), 'login', 'lastLogin');
			}
		}
		$text = $v['reason'] === 'schedule' ? L::t('It is outside working hours for your account') : L::t('Access from your network is closed');
		$ask = L::t('Give the administrator this code: %s', [$code]);
		$lang = str_replace('_', '-', \OCP\Server::get(\OCP\L10N\IFactory::class)->get('geoguard')->getLanguageCode());
		http_response_code(403);
		header('Cache-Control: no-store');
		header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'");
		header('X-Robots-Tag: noindex, nofollow');
		if ($surface === 'dav' || basename($this->request->getScriptName()) === 'public.php') {
			header('Content-Type: application/xml; charset=utf-8');
			echo '<?xml version="1.0" encoding="utf-8"?><d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns"><s:exception>Sabre\DAV\Exception\Forbidden</s:exception><s:message>' . htmlspecialchars($text . '. ' . $ask, ENT_XML1) . '</s:message></d:error>';
		} elseif ($surface === 'api' || str_contains($this->request->getHeader('Accept'), 'application/json')) {
			header('Content-Type: application/json; charset=utf-8');
			echo json_encode(['ocs' => ['meta' => ['status' => 'failure', 'statuscode' => 403, 'message' => $text . '. ' . $ask], 'data' => []]], JSON_UNESCAPED_UNICODE);
		} else {
			header('Content-Type: text/html; charset=utf-8');
			require __DIR__ . '/../../templates/blocked.php';
		}
		exit;
	}
}
