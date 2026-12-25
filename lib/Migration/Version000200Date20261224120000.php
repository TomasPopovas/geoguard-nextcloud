<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Types;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

class Version000200Date20261224120000 extends SimpleMigrationStep {
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();
		if ($schema->hasTable('geoguard_seen')) {
			return null;
		}
		$t = $schema->createTable('geoguard_seen');
		$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true]);
		$t->addColumn('account', Types::STRING, ['notnull' => true, 'length' => 64]);
		$t->addColumn('country', Types::STRING, ['notnull' => true, 'length' => 2]);
		$t->addColumn('first_ts', Types::BIGINT, ['notnull' => true]);
		$t->addColumn('last_ts', Types::BIGINT, ['notnull' => true]);
		$t->setPrimaryKey(['id']);
		$t->addUniqueIndex(['account', 'country'], 'geoguard_seen_uc');
		return $schema;
	}
}
