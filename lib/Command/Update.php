<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Sources;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Update extends Command {
	public function __construct(private Sources $sources) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:update')->setDescription('Download a database: dbip, rir, tor, hosting, custom')->addArgument('id', InputArgument::OPTIONAL);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$code = 0;
		foreach ($input->getArgument("id") ? [$input->getArgument("id")] : ["dbip", "rir"] as $id) {
			try {
				$this->sources->update($id);
				$output->writeln("$id: done, records: " . $this->sources->status()[$id]["count"]);
			} catch (\Exception $e) {
				$output->writeln("<error>$id: " . $e->getMessage() . "</error>");
				$code = 1;
			}
		}
		return $code;
	}
}
