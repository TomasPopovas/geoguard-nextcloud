<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Sources;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Import extends Command {
	public function __construct(private Sources $sources) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:import')->setDescription('Load a database from an MMDB, CSV, gz or zip file')->addArgument('id', InputArgument::REQUIRED, 'cmu, custom or dbip')->addArgument('file', InputArgument::REQUIRED);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$file = $input->getArgument("file");
		if (!is_readable($file)) {
			$output->writeln("<error>The file cannot be read</error>");
			return 1;
		}
		try {
			$this->sources->importFile($input->getArgument("id"), $file);
		} catch (\Exception $e) {
			$output->writeln("<error>" . $e->getMessage() . "</error>");
			return 1;
		}
		$output->writeln("Done, records: " . $this->sources->status()[$input->getArgument("id")]["count"]);
		return 0;
	}
}
