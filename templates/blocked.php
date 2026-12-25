<?php
use OCA\GeoGuard\L;

/** @var string $text @var string $ask @var string $lang @var array $v */
?>
<!DOCTYPE html>
<html lang="<?= htmlspecialchars($lang) ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title><?= htmlspecialchars($text) ?></title>
<style>
body{margin:0;min-height:100vh;box-sizing:border-box;padding:24px;display:flex;align-items:center;justify-content:center;background:#00679e;color:#1d2327;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:480px;padding:36px;border-radius:12px;background:#fff}
h1{margin:0 0 16px;font-size:26px;line-height:1.25}p{margin:0 0 14px}
</style>
</head>
<body>
<main>
<h1><?= htmlspecialchars($text) ?></h1>
<p><?= htmlspecialchars($v['reason'] === 'schedule'
	? L::t('Sign-in is allowed only during working hours. If you need access now, contact the administrator.')
	: L::t('Access to this server is not open from everywhere. If you work here and are travelling, ask the administrator to open access for a while.')) ?></p>
<p><strong><?= htmlspecialchars($ask) ?></strong></p>
</main>
</body>
</html>
