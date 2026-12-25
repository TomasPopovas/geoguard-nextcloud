<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Types;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

class Version000100Date20261224000000 extends SimpleMigrationStep {
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();
		if (!$schema->hasTable('geoguard_log')) {
			$t = $schema->createTable('geoguard_log');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('first_ts', Types::BIGINT, ['notnull' => true]);
			$t->addColumn('last_ts', Types::BIGINT, ['notnull' => true]);
			$t->addColumn('hits', Types::BIGINT, ['notnull' => true, 'default' => 1]);
			$t->addColumn('ip', Types::STRING, ['notnull' => true, 'length' => 64]);
			$t->addColumn('country', Types::STRING, ['notnull' => false, 'length' => 2]);
			$t->addColumn('account', Types::STRING, ['notnull' => true, 'length' => 80]);
			$t->addColumn('surface', Types::STRING, ['notnull' => true, 'length' => 16]);
			$t->addColumn('reason', Types::STRING, ['notnull' => true, 'length' => 32]);
			$t->addColumn('action', Types::STRING, ['notnull' => true, 'length' => 16]);
			$t->addColumn('code', Types::STRING, ['notnull' => true, 'length' => 16]);
			$t->addColumn('detail', Types::TEXT, ['notnull' => false]);
			$t->setPrimaryKey(['id']);
			$t->addIndex(['last_ts'], 'geoguard_log_last');
			$t->addIndex(['ip', 'first_ts'], 'geoguard_log_ip');
		}
		if (!$schema->hasTable('geoguard_bans')) {
			$t = $schema->createTable('geoguard_bans');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('ip', Types::STRING, ['notnull' => true, 'length' => 64]);
			$t->addColumn('until_ts', Types::BIGINT, ['notnull' => true]);
			$t->addColumn('created_ts', Types::BIGINT, ['notnull' => true]);
			$t->addColumn('strikes', Types::INTEGER, ['notnull' => true, 'default' => 1]);
			$t->addColumn('reason', Types::STRING, ['notnull' => true, 'length' => 32]);
			$t->setPrimaryKey(['id']);
			$t->addUniqueIndex(['ip'], 'geoguard_bans_ip');
		}
		return $schema;
	}
}
