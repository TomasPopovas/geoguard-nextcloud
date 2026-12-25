<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Journal;
use OCA\GeoGuard\Service\Rules;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Mode extends Command {
	public function __construct(private Rules $rules, private Journal $journal) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:mode')->setDescription('Show or change the mode: off, observe, block')->addArgument('mode', InputArgument::OPTIONAL);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$mode = $input->getArgument("mode");
		$rules = $this->rules->get();
		if ($mode !== null) {
			try {
				$new = Rules::clean(["mode" => $mode] + $rules);
			} catch (\InvalidArgumentException $e) {
				$output->writeln("<error>" . $e->getMessage() . "</error>");
				return 1;
			}
			$this->rules->set($new);
			$this->journal->add("config", "config", "occ", null, null, "admin", "mode: " . $rules["mode"] . " → $mode");
			$rules = $new;
		}
		$output->writeln("Mode: " . $rules["mode"]);
		return 0;
	}
}
