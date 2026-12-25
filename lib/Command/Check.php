<?php

declare(strict_types=1);

namespace OCA\GeoGuard\Command;

use OCA\GeoGuard\Service\Guard;
use OCA\GeoGuard\Service\Ip;
use OCA\GeoGuard\Service\Rules;
use OCA\GeoGuard\Service\Sources;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Check extends Command {
	public function __construct(private Guard $guard, private Sources $sources) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('geoguard:check')->setDescription('What the databases and rules say about an address')->addArgument('ip', InputArgument::REQUIRED);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$b = Ip::pack($input->getArgument("ip"));
		if ($b === null) {
			$output->writeln("<error>This is not an IP address</error>");
			return 1;
		}
		foreach ($this->sources->votes($b) as $id => $cc) {
			$output->writeln(sprintf("%-8s %s", $id, $cc ?? "no data"));
		}
		foreach (Rules::SURFACES as $s) {
			$v = $this->guard->verdict($b, $s, null);
			$output->writeln(sprintf("%-8s %s (%s, %s)", $s, $v["allow"] ? "allow" : "deny", $v["reason"], $v["country"] ?? "?"));
		}
		return 0;
	}
}
