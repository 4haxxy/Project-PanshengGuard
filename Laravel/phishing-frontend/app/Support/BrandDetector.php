<?php

namespace App\Support;

/**
 * Finds the brands an email names, and links that pose as one of them.
 *
 * The brand list is config/brands.php. A brand counts as mentioned when one of
 * its keywords appears as a whole word, or a link goes to its real domain or
 * to a lookalike host (one that contains the brand but is not its domain,
 * such as maybank2u-secure.example).
 */
class BrandDetector
{
    /** @var array<string, array{category: string, pattern: ?string, domains: list<string>, host_tokens: list<string>}> */
    private array $brands = [];

    public function __construct(?array $catalog = null)
    {
        foreach ($catalog ?? config('brands', []) as $name => $brand) {
            $alternatives = array_map(
                // A space in a keyword also matches an apostrophe or hyphen.
                fn (string $keyword) => str_replace(' ', "[\\s'\u{2019}\\-]*", preg_quote(mb_strtolower($keyword), '~')),
                $brand['keywords'] ?? [],
            );

            $this->brands[$name] = [
                'category' => $brand['category'] ?? 'Other',
                'pattern' => $alternatives
                    ? '~(?<![\p{L}\p{N}])(?:' . implode('|', $alternatives) . ')(?![\p{L}\p{N}])~iu'
                    : null,
                'domains' => array_map('strtolower', $brand['domains'] ?? []),
                'host_tokens' => array_map('strtolower', $brand['host_tokens'] ?? []),
            ];
        }
    }

    /**
     * @param  list<string>  $hosts  link hosts found in the email
     * @return array<string, array{category: string, lookalikes: list<string>}>  keyed by brand name
     */
    public function detect(string $text, array $hosts = []): array
    {
        $found = [];
        $hosts = array_values(array_unique(array_filter(array_map([self::class, 'normaliseHost'], $hosts))));

        foreach ($this->brands as $name => $brand) {
            $named = $brand['pattern'] !== null && preg_match($brand['pattern'], $text) === 1;
            $lookalikes = [];

            foreach ($hosts as $host) {
                if ($this->isOfficial($host, $brand['domains'])) {
                    $named = true;
                } elseif ($this->pointsAt($host, $brand['host_tokens'])) {
                    $lookalikes[] = $host;
                }
            }

            if ($named || $lookalikes) {
                $found[$name] = ['category' => $brand['category'], 'lookalikes' => $lookalikes];
            }
        }

        return $found;
    }

    /** @return array<string, string> brand name => category */
    public function categories(): array
    {
        return array_map(fn ($brand) => $brand['category'], $this->brands);
    }

    /** The brand's main real domain, to show next to a lookalike. */
    public function officialDomain(string $brand): ?string
    {
        return $this->brands[$brand]['domains'][0] ?? null;
    }

    /** Lower case, no "www.", no port. Empty string when it is not a host. */
    public static function normaliseHost(?string $host): string
    {
        $host = strtolower(trim((string) $host));
        $host = preg_replace('/:\d+$/', '', $host);

        return preg_replace('/^www\./', '', $host) ?? '';
    }

    private function isOfficial(string $host, array $domains): bool
    {
        foreach ($domains as $domain) {
            if ($host === $domain || str_ends_with($host, '.' . $domain)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Does a dot- or hyphen-separated part of the host start with a token, or
     * with a misspelling of it? Short tokens must match a whole part, so
     * "digi" leaves "digital" alone.
     */
    private function pointsAt(string $host, array $tokens): bool
    {
        $parts = preg_split('/[.\-]/', $host) ?: [];

        foreach ($tokens as $token) {
            foreach ($parts as $part) {
                $matches = strlen($token) <= 4
                    ? $part === $token
                    : str_starts_with($part, $token) || self::isTyposquat($part, $token);

                if ($matches) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Typosquatting: the part starts with the token give or take one letter
     * added, dropped or changed ("maybannk2u", "mybank", "paypa1"). Only for
     * tokens of six letters or more, and the first letter has to agree, which
     * keeps ordinary words such as "cloudflare" from looking like "icloud".
     */
    private static function isTyposquat(string $part, string $token): bool
    {
        $length = strlen($token);

        if ($length < 6 || $part === '' || $part[0] !== $token[0]) {
            return false;
        }

        foreach ([$length - 1, $length, $length + 1] as $take) {
            if (strlen($part) >= $take && levenshtein(substr($part, 0, $take), $token) <= 1) {
                return true;
            }
        }

        return false;
    }
}
