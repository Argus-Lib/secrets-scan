<?php
declare(strict_types=1);
require __DIR__ . '/argus_secrets.php';
use ArgusSecrets\Scanner;
$v = json_decode(file_get_contents($argv[1]), true);
$fails = 0;
foreach ($v['cases'] as $c) {
    $found = Scanner::scan($c['text']);
    foreach ($c['expect'] as $w) { if (!in_array($w, $found, true)) { echo "  FAIL {$c['name']} $w\n"; $fails++; } }
    if (empty($c['expect']) && count($found) > 0) { echo "  FAIL fp {$c['name']}\n"; $fails++; }
}
foreach ($v['entropy'] as $e) { if (abs(Scanner::entropy($e['text']) - $e['entropy']) > 0.001) { echo "  FAIL entropy\n"; $fails++; } }
echo $fails === 0 ? "SECRETS-SCAN (php): all passed\n" : "SECRETS-SCAN (php): failures\n";
exit($fails === 0 ? 0 : 1);
