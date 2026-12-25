<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Controller;

use OCA\GeoGuard\L;
use OCA\GeoGuard\AppInfo\Application;
use OCA\GeoGuard\Service\Export;
use OCA\GeoGuard\Service\Guard;
use OCA\GeoGuard\Service\Ip;
use OCA\GeoGuard\Service\Journal;
use OCA\GeoGuard\Service\Proxy;
use OCA\GeoGuard\Service\Rules;
use OCA\GeoGuard\Service\Siem;
use OCA\GeoGuard\Service\Sources;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\DataDownloadResponse;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IGroupManager;
use OCP\IRequest;
use OCP\IUserManager;

/** Every method is for administrators only: that is the default of the framework. */
class AdminController extends Controller {
	public function __construct(
		IRequest $request,
		private Rules $rules,
		private Sources $sources,
		private Journal $journal,
		private Guard $guard,
		private Proxy $proxy,
		private Export $export,
		private Siem $siem,
		private IUserManager $users,
		private IGroupManager $groups,
		private ?string $userId,
	) {
		parent::__construct(Application::ID, $request);
	}

	public function state(): JSONResponse {
		$ip = $this->guard->packedIp();
		$traps = array_values(array_filter($this->rules->get()['traps']['names'], fn (string $n) => $this->users->userExists($n)));
		return new JSONResponse([
			'rules' => $this->rules->get(),
			'sources' => $this->sources->status(),
			'stats' => $this->journal->stats(time() - 86400),
			'bans' => $this->journal->bans(),
			'me' => ['ip' => $this->request->getRemoteAddress(), 'country' => $ip ? $this->sources->country($ip) : null] + $this->myVerdict($this->rules->get()),
			'proxy' => $this->proxy->problem(),
			'realTraps' => $traps,
			'siem' => $this->siem->state(),
		]);
	}

	/** Would these rules let the current administrator work? */
	private function myVerdict(array $rules): array {
		foreach (['web', 'admin'] as $surface) {
			$v = $this->guard->verdict($this->guard->packedIp(), $surface, $this->userId, $rules, false);
			if (!$v['allow']) {
				return ['allow' => false, 'reason' => $v['reason']];
			}
		}
		return ['allow' => true, 'reason' => $v['reason']];
	}

	public function save(array $rules): JSONResponse {
		try {
			$new = Rules::clean($rules);
			if ($new['mode'] === 'block' && !$this->sources->hasCountries($new)) {
				throw new \InvalidArgumentException(L::t('None of the selected databases is loaded. Load it on the IP databases tab or select another one'));
			}
			foreach ($new['exceptions'] as $e) {
				if ($e['type'] === 'user' && !$this->users->userExists($e['value']) || $e['type'] === 'group' && !$this->groups->groupExists($e['value'])) {
					throw new \InvalidArgumentException(L::t('No such account or group: %s', [$e['value']]));
				}
			}
			foreach ($new['schedule']['rows'] as $r) {
				if (!$this->groups->groupExists($r['group'])) {
					throw new \InvalidArgumentException(L::t('No such account or group: %s', [$r['group']]));
				}
			}
			if ($new['mode'] === 'block' && !$this->myVerdict($new)['allow']) {
				throw new \InvalidArgumentException(L::t('With these rules you would lose access from your address %s. Add your country or network. Nothing was saved', [$this->request->getRemoteAddress()]));
			}
		} catch (\InvalidArgumentException $e) {
			return new JSONResponse(['error' => $e->getMessage()], Http::STATUS_UNPROCESSABLE_ENTITY);
		}
		$old = $this->rules->get();
		$changed = [];
		foreach ($new as $k => $v) {
			if ($v != $old[$k]) {
				$changed[$k] = ['old' => $old[$k], 'new' => $v];
			}
		}
		if ($changed) {
			if ($new['siem']['on'] && !$old['siem']['on']) {
				$this->siem->startFromNow();
			}
			$this->rules->set($new);
			$this->journal->add('config', 'config', $this->request->getRemoteAddress(), null, $this->userId, 'admin', json_encode($changed, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
		}
		return $this->state();
	}

	public function check(string $ip): JSONResponse {
		$b = Ip::pack($ip);
		if ($b === null) {
			return new JSONResponse(['error' => L::t('This is not an IPv4 or IPv6 address')], Http::STATUS_UNPROCESSABLE_ENTITY);
		}
		$out = ['ip' => inet_ntop($b), 'reserved' => Ip::isReserved($b), 'votes' => $this->sources->votes($b), 'tor' => $this->sources->isTor($b), 'country' => $this->sources->country($b), 'surfaces' => []];
		foreach (Rules::SURFACES as $s) {
			$out['surfaces'][$s] = $this->guard->verdict($b, $s, null);
		}
		return new JSONResponse($out);
	}

	public function journal(string $filter = '', int $offset = 0): JSONResponse {
		return new JSONResponse($this->journal->rows($filter, 100, max(0, $offset)));
	}

	#[NoCSRFRequired]
	public function csv(string $filter = ''): DataDownloadResponse {
		$f = fopen('php://temp', 'w+');
		fwrite($f, "\xEF\xBB\xBF");
		fputcsv($f, [L::t('First event (UTC)'), L::t('Last event (UTC)'), L::t('Repeats'), L::t('Address'), L::t('Country'), L::t('Account name'), L::t('Access point'), L::t('Reason'), L::t('Result'), L::t('Code'), L::t('Details')], ';', '"', '');
		foreach ($this->journal->rows($filter, 50000) as $r) {
			$row = [gmdate('Y-m-d H:i:s', $r['first_ts']), gmdate('Y-m-d H:i:s', $r['last_ts']), $r['hits'], $r['ip'], $r['country'], $r['account'], $r['surface'], $r['reason'], $r['action'], $r['code'], $r['detail']];
			// A cell that starts like a formula would run in Excel
			fputcsv($f, array_map(fn ($c) => preg_match('/^[=+\-@\t\r]/', (string)$c) ? "'" . $c : $c, $row), ';', '"', '');
		}
		rewind($f);
		return new DataDownloadResponse((string)stream_get_contents($f), 'geoguard-' . date('Y-m-d') . '.csv', 'text/csv; charset=utf-8');
	}

	public function update(string $id): JSONResponse {
		return $this->sourceAction($id, 'update', fn () => $this->sources->update($id));
	}

	public function upload(string $id): JSONResponse {
		return $this->sourceAction($id, 'file upload', function () use ($id): void {
			$file = $this->request->getUploadedFile('file');
			if (!is_array($file) || ($file['error'] ?? 1) !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])) {
				throw new \InvalidArgumentException(L::t('The file was not uploaded. Check its size'));
			}
			$this->sources->importFile($id, $file['tmp_name']);
		});
	}

	public function rollback(string $id): JSONResponse {
		return $this->sourceAction($id, 'restore previous', fn () => $this->sources->rollback($id));
	}

	private function sourceAction(string $id, string $what, \Closure $do): JSONResponse {
		try {
			$do();
		} catch (\Exception $e) {
			return new JSONResponse(['error' => $e->getMessage()], Http::STATUS_UNPROCESSABLE_ENTITY);
		}
		$this->journal->add('config', 'config', $this->request->getRemoteAddress(), null, $this->userId, 'admin', "database $id: $what");
		return $this->state();
	}

	#[NoCSRFRequired]
	public function export(string $format): DataDownloadResponse|JSONResponse {
		try {
			$text = $this->export->make($format);
		} catch (\InvalidArgumentException $e) {
			return new JSONResponse(['error' => $e->getMessage()], Http::STATUS_UNPROCESSABLE_ENTITY);
		}
		return new DataDownloadResponse($text, Export::FILES[$format], 'text/plain; charset=utf-8');
	}

	public function siemTest(): JSONResponse {
		try {
			$this->siem->test();
		} catch (\Exception $e) {
			return new JSONResponse(['error' => $e->getMessage()], Http::STATUS_UNPROCESSABLE_ENTITY);
		}
		return $this->state();
	}

	public function unban(int $id): JSONResponse {
		$ip = $this->journal->unbanId($id);
		if ($ip !== null) {
			$this->journal->add('config', 'config', $this->request->getRemoteAddress(), null, $this->userId, 'admin', "ban lifted: $ip");
		}
		return $this->state();
	}
}
