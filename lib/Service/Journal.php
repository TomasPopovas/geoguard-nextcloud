<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCA\GeoGuard\AppInfo\Application;
use OCP\DB\Exception as DbException;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\ICache;
use OCP\ICacheFactory;
use OCP\IDBConnection;
use OCP\Security\ISecureRandom;
use Psr\Log\LoggerInterface;

/** Event journal and the list of banned addresses. */
class Journal {
	private const LOG = 'geoguard_log';
	private const BANS = 'geoguard_bans';
	/** Repeats of one event within this time are counted in one row */
	private const MERGE = 600;

	private ICache $cache;
	/** Whether the last add() made a new row rather than counted a repeat */
	public bool $fresh = false;

	public function __construct(
		private IDBConnection $db,
		private ISecureRandom $random,
		private LoggerInterface $logger,
		ICacheFactory $cacheFactory,
	) {
		$this->cache = $cacheFactory->createDistributed('geoguard');
	}

	/** @return string code that a blocked visitor can quote to the administrator */
	public function add(string $action, string $reason, string $ip, ?string $country, ?string $uid, string $surface, string $detail = ''): string {
		$this->fresh = false;
		$now = time();
		$uid = mb_substr((string)$uid, 0, 64);
		if ($action !== 'config') {
			$q = $this->db->getQueryBuilder();
			$q->select('id', 'code')->from(self::LOG)
				->where($q->expr()->eq('ip', $q->createNamedParameter($ip)))
				->andWhere($q->expr()->gt('first_ts', $q->createNamedParameter($now - self::MERGE, IQueryBuilder::PARAM_INT)))
				->andWhere($q->expr()->eq('action', $q->createNamedParameter($action)))
				->andWhere($q->expr()->eq('reason', $q->createNamedParameter($reason)))
				->andWhere($q->expr()->eq('surface', $q->createNamedParameter($surface)));
			// Oracle stores '' as NULL, hence the prefix
			$q->andWhere($q->expr()->eq('account', $q->createNamedParameter('u:' . $uid)))->setMaxResults(1);
			$res = $q->executeQuery();
			$row = $res->fetchAssociative();
			$res->closeCursor();
			if ($row) {
				$u = $this->db->getQueryBuilder();
				$u->update(self::LOG)
					->set('hits', $u->createFunction('hits + 1'))
					->set('last_ts', $u->createNamedParameter($now, IQueryBuilder::PARAM_INT))
					->where($u->expr()->eq('id', $u->createNamedParameter((int)$row['id'], IQueryBuilder::PARAM_INT)));
				$u->executeStatement();
				return (string)$row['code'];
			}
		}
		$code = $this->random->generate(4, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789') . '-' . $this->random->generate(4, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789');
		$i = $this->db->getQueryBuilder();
		$i->insert(self::LOG)->values([
			'first_ts' => $i->createNamedParameter($now, IQueryBuilder::PARAM_INT),
			'last_ts' => $i->createNamedParameter($now, IQueryBuilder::PARAM_INT),
			'hits' => $i->createNamedParameter(1, IQueryBuilder::PARAM_INT),
			'ip' => $i->createNamedParameter($ip),
			'country' => $i->createNamedParameter($country),
			'account' => $i->createNamedParameter('u:' . $uid),
			'surface' => $i->createNamedParameter($surface),
			'reason' => $i->createNamedParameter($reason),
			'action' => $i->createNamedParameter($action),
			'code' => $i->createNamedParameter($code),
			'detail' => $i->createNamedParameter($detail),
		]);
		$i->executeStatement();
		$this->fresh = true;
		if ($action === 'deny') {
			$this->logger->warning('GeoGuard: access denied for {ip} ({country}), reason {reason}, code {code}', [
				'app' => Application::ID, 'ip' => $ip, 'country' => $country ?? '?', 'reason' => $reason, 'code' => $code,
			]);
		}
		return $code;
	}

	/** Successful logins come with every request of some clients, so repeats skip the database */
	public function login(string $ip, ?string $country, string $uid, string $surface): void {
		$key = 'login:' . hash('xxh128', $ip . '|' . $uid . '|' . $surface);
		if ($this->cache->get($key) === null) {
			$this->cache->set($key, 1, self::MERGE);
			$this->add('login', 'login', $ip, $country, $uid, $surface);
		}
	}

	/** Failed logins from the address since the given moment */
	public function failures(string $banKey, int $since): int {
		$q = $this->db->getQueryBuilder();
		$q->select($q->func()->sum('hits'))->from(self::LOG)
			->where($q->expr()->eq('action', $q->createNamedParameter('fail')))
			->andWhere($q->expr()->gte('last_ts', $q->createNamedParameter($since, IQueryBuilder::PARAM_INT)));
		if (str_ends_with($banKey, '/64')) {
			$q->andWhere($q->expr()->eq('detail', $q->createNamedParameter($banKey)));
		} else {
			$q->andWhere($q->expr()->eq('ip', $q->createNamedParameter($banKey)));
		}
		$res = $q->executeQuery();
		$n = (int)$res->fetchOne();
		$res->closeCursor();
		return $n;
	}

	public function rows(string $filter, int $limit, int $offset = 0): array {
		$q = $this->db->getQueryBuilder();
		$q->select('*')->from(self::LOG)->orderBy('last_ts', 'DESC')->addOrderBy('id', 'DESC')->setMaxResults($limit)->setFirstResult($offset);
		if ($filter !== '') {
			$q->where($q->expr()->eq('action', $q->createNamedParameter($filter)));
		}
		$res = $q->executeQuery();
		$rows = $res->fetchAllAssociative();
		$res->closeCursor();
		return array_map(function (array $r): array {
			foreach (['id', 'first_ts', 'last_ts', 'hits'] as $k) {
				$r[$k] = (int)$r[$k];
			}
			$r['account'] = substr((string)$r['account'], 2);
			return $r;
		}, $rows);
	}

	public function lastId(): int {
		$q = $this->db->getQueryBuilder();
		$res = $q->select($q->func()->max('id'))->from(self::LOG)->executeQuery();
		$id = (int)$res->fetchOne();
		$res->closeCursor();
		return $id;
	}

	public function after(int $id, int $limit): array {
		$q = $this->db->getQueryBuilder();
		$res = $q->select('*')->from(self::LOG)->where($q->expr()->gt('id', $q->createNamedParameter($id, IQueryBuilder::PARAM_INT)))->orderBy('id')->setMaxResults($limit)->executeQuery();
		$rows = $res->fetchAllAssociative();
		$res->closeCursor();
		return $rows;
	}

	/** Totals for the overview page */
	public function stats(int $since): array {
		$out = ['deny' => 0, 'would' => 0, 'login' => 0, 'fail' => 0, 'alert' => 0, 'countries' => []];
		$q = $this->db->getQueryBuilder();
		$q->select('action', 'country')->selectAlias($q->func()->sum('hits'), 'n')->from(self::LOG)
			->where($q->expr()->gte('last_ts', $q->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->andWhere($q->expr()->neq('action', $q->createNamedParameter('config')))
			->groupBy('action', 'country');
		$res = $q->executeQuery();
		while ($r = $res->fetchAssociative()) {
			$out[$r['action']] = ($out[$r['action']] ?? 0) + (int)$r['n'];
			if ($r['action'] === 'deny' || $r['action'] === 'would') {
				$cc = $r['country'] ?? '';
				$out['countries'][$cc] = ($out['countries'][$cc] ?? 0) + (int)$r['n'];
			}
		}
		$res->closeCursor();
		arsort($out['countries']);
		$out['countries'] = (object)array_slice($out['countries'], 0, 8, true);
		$q = $this->db->getQueryBuilder();
		$q->select($q->createFunction('COUNT(DISTINCT ' . $q->getColumnName('account') . ')'))->from(self::LOG)
			->where($q->expr()->gte('last_ts', $q->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->andWhere($q->expr()->in('action', $q->createNamedParameter(['deny', 'would'], IQueryBuilder::PARAM_STR_ARRAY)))
			->andWhere($q->expr()->neq('account', $q->createNamedParameter('u:')));
		$res = $q->executeQuery();
		$out['people'] = (int)$res->fetchOne();
		$res->closeCursor();
		return $out;
	}

	public function isBanned(string $banKey): bool {
		$until = $this->cache->get('ban:' . $banKey);
		if ($until === null) {
			$q = $this->db->getQueryBuilder();
			$q->select('until_ts')->from(self::BANS)->where($q->expr()->eq('ip', $q->createNamedParameter($banKey)));
			$res = $q->executeQuery();
			$until = (int)$res->fetchOne();
			$res->closeCursor();
			$this->cache->set('ban:' . $banKey, $until, 60);
		}
		return (int)$until > time();
	}

	public function ban(string $banKey, string $reason, int $hours, int $repeatHours): void {
		$q = $this->db->getQueryBuilder();
		$q->select('id', 'strikes', 'until_ts')->from(self::BANS)->where($q->expr()->eq('ip', $q->createNamedParameter($banKey)));
		$res = $q->executeQuery();
		$row = $res->fetchAssociative();
		$res->closeCursor();
		$now = time();
		if ($row && (int)$row['until_ts'] > $now) {
			return;
		}
		$until = $now + 3600 * ($row ? $repeatHours : $hours);
		if ($row) {
			$u = $this->db->getQueryBuilder();
			$u->update(self::BANS)
				->set('until_ts', $u->createNamedParameter($until, IQueryBuilder::PARAM_INT))
				->set('created_ts', $u->createNamedParameter($now, IQueryBuilder::PARAM_INT))
				->set('strikes', $u->createNamedParameter((int)$row['strikes'] + 1, IQueryBuilder::PARAM_INT))
				->set('reason', $u->createNamedParameter($reason))
				->where($u->expr()->eq('id', $u->createNamedParameter((int)$row['id'], IQueryBuilder::PARAM_INT)));
			$u->executeStatement();
		} else {
			$i = $this->db->getQueryBuilder();
			$i->insert(self::BANS)->values([
				'ip' => $i->createNamedParameter($banKey),
				'until_ts' => $i->createNamedParameter($until, IQueryBuilder::PARAM_INT),
				'created_ts' => $i->createNamedParameter($now, IQueryBuilder::PARAM_INT),
				'strikes' => $i->createNamedParameter(1, IQueryBuilder::PARAM_INT),
				'reason' => $i->createNamedParameter($reason),
			]);
			try {
				$i->executeStatement();
			} catch (DbException $e) {
				// A parallel request has just banned the same address
				if ($e->getReason() !== DbException::REASON_UNIQUE_CONSTRAINT_VIOLATION) {
					throw $e;
				}
			}
		}
		$this->cache->set('ban:' . $banKey, $until, 60);
	}

	public function bans(): array {
		$q = $this->db->getQueryBuilder();
		$q->select('*')->from(self::BANS)->where($q->expr()->gt('until_ts', $q->createNamedParameter(time(), IQueryBuilder::PARAM_INT)))->orderBy('created_ts', 'DESC')->setMaxResults(200);
		$res = $q->executeQuery();
		$rows = $res->fetchAllAssociative();
		$res->closeCursor();
		return array_map(fn (array $r) => ['id' => (int)$r['id'], 'ip' => $r['ip'], 'until' => (int)$r['until_ts'], 'strikes' => (int)$r['strikes'], 'reason' => $r['reason']], $rows);
	}

	public function unbanId(int $id): ?string {
		foreach ($this->bans() as $b) {
			if ($b['id'] === $id) {
				$this->unban($b['ip']);
				return $b['ip'];
			}
		}
		return null;
	}

	public function unban(string $banKey): bool {
		$q = $this->db->getQueryBuilder();
		$n = $q->delete(self::BANS)->where($q->expr()->eq('ip', $q->createNamedParameter($banKey)))->executeStatement();
		// Earlier failures must not ban the address again at the next typo
		$q = $this->db->getQueryBuilder();
		$q->update(self::LOG)->set('action', $q->createNamedParameter('fail_old'))
			->where($q->expr()->eq('action', $q->createNamedParameter('fail')))
			->andWhere($q->expr()->orX($q->expr()->eq('ip', $q->createNamedParameter($banKey)), $q->expr()->eq('detail', $q->createNamedParameter($banKey))));
		$q->executeStatement();
		$this->cache->remove('ban:' . $banKey);
		return $n > 0;
	}

	public function cleanup(int $days): void {
		$old = time() - $days * 86400;
		$q = $this->db->getQueryBuilder();
		$q->delete(self::LOG)->where($q->expr()->lt('last_ts', $q->createNamedParameter($old, IQueryBuilder::PARAM_INT)))->executeStatement();
		$q = $this->db->getQueryBuilder();
		// Ended bans stay for 30 days so that a repeat gets the longer term
		$q->delete(self::BANS)->where($q->expr()->lt('until_ts', $q->createNamedParameter(time() - 30 * 86400, IQueryBuilder::PARAM_INT)))->executeStatement();
	}
}
