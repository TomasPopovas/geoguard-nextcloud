<?php

declare(strict_types=1);

return ['routes' => [
	['name' => 'admin#state', 'url' => '/api/state', 'verb' => 'GET'],
	['name' => 'admin#save', 'url' => '/api/rules', 'verb' => 'PUT'],
	['name' => 'admin#check', 'url' => '/api/check', 'verb' => 'GET'],
	['name' => 'admin#journal', 'url' => '/api/journal', 'verb' => 'GET'],
	['name' => 'admin#csv', 'url' => '/api/journal.csv', 'verb' => 'GET'],
	['name' => 'admin#update', 'url' => '/api/sources/{id}/update', 'verb' => 'POST'],
	['name' => 'admin#upload', 'url' => '/api/sources/{id}/upload', 'verb' => 'POST'],
	['name' => 'admin#rollback', 'url' => '/api/sources/{id}/rollback', 'verb' => 'POST'],
	['name' => 'admin#export', 'url' => '/api/export/{format}', 'verb' => 'GET'],
	['name' => 'admin#siemTest', 'url' => '/api/siem/test', 'verb' => 'POST'],
	['name' => 'admin#unban', 'url' => '/api/bans/{id}', 'verb' => 'DELETE'],
]];
