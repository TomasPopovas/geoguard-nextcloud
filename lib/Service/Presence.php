<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Service;

use OCP\DB\Exception as DbException;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\ICache;
use OCP\ICacheFactory;
use OCP\IDBConnection;

/** Countries each person has worked from, with the time of the last request. */
class Presence {
	private const TABLE = 'geoguard_seen';
	private const REFRESH = 600;
	/** Airliner speed in km/h; trips under an hour are ignored because borders are close and databases err */
	private const SPEED = 900;

	private ICache $cache;
	private static ?string $table = null;

	public function __construct(
		private IDBConnection $db,
		ICacheFactory $cacheFactory,
	) {
		$this->cache = $cacheFactory->createDistributed('geoguard');
	}

	private function key(string $uid, string $cc): string {
		return 'pos:' . hash('xxh128', $uid) . $cc;
	}

	public function isRecent(string $uid, string $cc): bool {
		return $this->cache->get($this->key($uid, $cc)) !== null;
	}

	/** @return array<string, int> country => time of the last request */
	public function seen(string $uid): array {
		$q = $this->db->getQueryBuilder();
		$res = $q->select('country', 'last_ts')->from(self::TABLE)->where($q->expr()->eq('account', $q->createNamedParameter($uid)))->executeQuery();
		$out = [];
		while ($r = $res->fetchAssociative()) {
			$out[$r['country']] = (int)$r['last_ts'];
		}
		$res->closeCursor();
		return $out;
	}

	public function touch(string $uid, string $cc, bool $known): void {
		$this->cache->set($this->key($uid, $cc), 1, self::REFRESH);
		$q = $this->db->getQueryBuilder();
		if ($known) {
			$q->update(self::TABLE)->set('last_ts', $q->createNamedParameter(time(), IQueryBuilder::PARAM_INT))
				->where($q->expr()->eq('account', $q->createNamedParameter($uid)))
				->andWhere($q->expr()->eq('country', $q->createNamedParameter($cc)));
			$q->executeStatement();
			return;
		}
		$q->insert(self::TABLE)->values([
			'account' => $q->createNamedParameter($uid),
			'country' => $q->createNamedParameter($cc),
			'first_ts' => $q->createNamedParameter(time(), IQueryBuilder::PARAM_INT),
			'last_ts' => $q->createNamedParameter(time(), IQueryBuilder::PARAM_INT),
		]);
		try {
			$q->executeStatement();
		} catch (DbException $e) {
			// A parallel request has just written the same row
			if ($e->getReason() !== DbException::REASON_UNIQUE_CONSTRAINT_VIOLATION) {
				throw $e;
			}
		}
	}

	public function forget(string $uid): int {
		foreach (array_keys($this->seen($uid)) as $cc) {
			$this->cache->remove($this->key($uid, $cc));
		}
		$q = $this->db->getQueryBuilder();
		return $q->delete(self::TABLE)->where($q->expr()->eq('account', $q->createNamedParameter($uid)))->executeStatement();
	}

	/** The country that the person could not have left in time, or null */
	public static function impossible(array $seen, string $cc, int $now): ?string {
		foreach ($seen as $from => $last) {
			$hours = self::distance($from, $cc) / self::SPEED;
			if ($hours >= 1 && $now - $last < $hours * 3600) {
				return $from;
			}
		}
		return null;
	}

	/** Kilometres between the closest large cities of two countries, less a margin of 150 km; 0 if unknown */
	public static function distance(string $a, string $b): int {
		if ($a === $b) {
			return 0;
		}
		self::$table ??= (string)file_get_contents(__DIR__ . '/../../data/distance.bin');
		$n = (int)strpos(self::$table, "\n");
		$codes = str_split(substr(self::$table, 0, $n), 2);
		$i = array_search($a, $codes, true);
		$j = array_search($b, $codes, true);
		if ($i === false || $j === false) {
			return 0;
		}
		if ($i < $j) {
			[$i, $j] = [$j, $i];
		}
		return 100 * ord(self::$table[$n + 1 + intdiv($i * ($i - 1), 2) + $j]);
	}
}
