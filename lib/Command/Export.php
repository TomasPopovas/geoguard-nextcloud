<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Export as Exporter;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Export extends Command {
	public function __construct(private Exporter $export) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:export')->setDescription('Print the rules for nginx, nftables or fail2ban')->addArgument('format', InputArgument::REQUIRED);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		try {
			$text = $this->export->make($input->getArgument('format'));
		} catch (\InvalidArgumentException $e) {
			$output->writeln('<error>' . $e->getMessage() . '</error>');
			return 1;
		}
		$output->write($text, false, OutputInterface::OUTPUT_RAW);
		return 0;
	}
}
