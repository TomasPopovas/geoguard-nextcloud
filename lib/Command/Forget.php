<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Presence;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Forget extends Command {
	public function __construct(private Presence $presence) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:forget')->setDescription('Forget where a person worked from before')->addArgument('user', InputArgument::REQUIRED);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$n = $this->presence->forget($input->getArgument('user'));
		$output->writeln($n ? "Done, countries forgotten: $n" : 'Nothing is recorded about this person');
		return 0;
	}
}
