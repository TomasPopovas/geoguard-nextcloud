<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Ip;
use OCA\GeoGuard\Service\Journal;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Unban extends Command {
	public function __construct(private Journal $journal) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:unban')->setDescription('Lift the automatic ban from an address')->addArgument('ip', InputArgument::REQUIRED);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$b = Ip::pack(explode("/", $input->getArgument("ip"))[0]);
		if ($b === null) {
			$output->writeln("<error>This is not an IP address</error>");
			return 1;
		}
		$output->writeln($this->journal->unban(Ip::banKey($b)) ? "Ban lifted, takes effect within a minute" : "This address was not banned");
		return 0;
	}
}
