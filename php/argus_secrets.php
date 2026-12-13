<?php
declare(strict_types=1);
namespace ArgusSecrets;
final class Scanner {
    private const RULES = [
        'AWS_ACCESS_KEY' => '/\bAKIA[0-9A-Z]{16}\b/',
        'GITHUB_TOKEN' => '/\bgh[pousr]_[A-Za-z0-9]{36,}\b/',
        'SLACK_TOKEN' => '/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/',
        'GOOGLE_API_KEY' => '/\bAIza[0-9A-Za-z_-]{35}\b/',
        'PRIVATE_KEY_BLOCK' => '/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/',
        'JWT' => '/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/',
        'STRIPE_KEY' => '/\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/',
        'BEARER_AUTH' => '/\bBearer\s+[A-Za-z0-9._~+\/-]{20,}=*/i',
    ];
    public static function scan(string $text): array {
        $found = [];
        foreach (self::RULES as $id => $re) { if (preg_match($re, $text)) $found[] = $id; }
        return $found;
    }
    public static function entropy(string $s): float {
        if ($s === '') return 0.0;
        $len = strlen($s); $freq = [];
        for ($i = 0; $i < $len; $i++) { $c = $s[$i]; $freq[$c] = ($freq[$c] ?? 0) + 1; }
        $ent = 0.0;
        foreach ($freq as $c) { $p = $c / $len; $ent -= $p * log($p, 2); }
        return $ent;
    }
}
