<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Diagnostics;

use Kanopi\Firewall\Diagnostics\Diagnosis;
use Kanopi\Firewall\Diagnostics\Doctor;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Kanopi\Firewall\Utility\Config;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * A challenge pass cookie Pantheon's CDN would strip (#492).
 */
final class PantheonPassCookieTest extends AbstractTestCase
{
    /**
     * @param array<string, mixed> $challenge
     * @param array<int, array<string, mixed>>|null $plugins
     *
     * @return array<int, Diagnosis>
     *   The Pantheon findings only.
     */
    private function diagnose(?string $environment, array $challenge, ?array $plugins = null): array
    {
        $doctor = new class ([[
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'plugins' => $plugins ?? [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'challenge',
                'enable' => true,
                'metadata' => ['name' => 'search'],
                'config' => ['path@starts_with:/search'],
            ]],
        ]]) extends Doctor {
            public ?string $environment = null;

            protected function environmentValue(string $name): ?string
            {
                return $name === 'PANTHEON_ENVIRONMENT' ? $this->environment : null;
            }
        };
        $doctor->environment = $environment;

        return array_values(array_filter(
            $doctor->run(),
            static fn(Diagnosis $d): bool => str_contains($d->title, 'Pantheon')
        ));
    }

    /**
     * The default name on Pantheon is the case every new install hits.
     */
    public function testTheDefaultCookieOnPantheonIsReported(): void
    {
        $findings = $this->diagnose('live', []);

        $this->assertCount(1, $findings);
        $this->assertSame(Diagnosis::WARNING, $findings[0]->status);
        $this->assertSame('Pantheon will strip the challenge pass cookie `fw_challenge_pass`', $findings[0]->title);
        $this->assertStringContainsString('PANTHEON_ENVIRONMENT is live', (string) $findings[0]->detail);
        $this->assertStringContainsString('STYXKEY_fw_challenge_pass', (string) $findings[0]->detail);
        $this->assertStringContainsString('challenge-pantheon.yml', (string) $findings[0]->detail);
    }

    public function testAnotherUnprefixedNameIsReported(): void
    {
        $findings = $this->diagnose('dev', ['cookie_name' => 'my_pass']);

        $this->assertSame('Pantheon will strip the challenge pass cookie `my_pass`', $findings[0]->title);
    }

    public function testAPrefixedNameIsConfirmed(): void
    {
        $findings = $this->diagnose('live', ['cookie_name' => 'STYXKEY_fw_challenge_pass']);

        $this->assertCount(1, $findings);
        $this->assertSame(Diagnosis::OK, $findings[0]->status);
    }

    /**
     * Nothing to say off Pantheon, with no cookie, or with nothing challenging.
     *
     * @return array<string, array{0: ?string, 1: array<string, mixed>, 2: array<int, array<string, mixed>>|null}>
     */
    public static function quietProvider(): array
    {
        $rule = static fn(string $response, bool $enable = true): array => [
            'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
            'response' => $response,
            'enable' => $enable,
            'metadata' => ['name' => 'r'],
            'config' => ['path@starts_with:/search'],
        ];

        return [
            'not on Pantheon' => [null, [], null],
            'an empty PANTHEON_ENVIRONMENT' => ['', [], null],
            'no cookie, passes in the header' => ['live', ['cookie_name' => ''], null],
            'a cookie name that is not a string' => ['live', ['cookie_name' => ['x']], null],
            'nothing challenges' => ['live', [], [$rule('block')]],
            'the challenge rule is disabled' => ['live', [], [$rule('challenge', false)]],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     * @param array<int, array<string, mixed>>|null $plugins
     */
    #[DataProvider('quietProvider')]
    public function testNothingIsReportedWhereTheCookieCannotBeStripped(?string $environment, array $challenge, ?array $plugins): void
    {
        $this->assertSame([], $this->diagnose($environment, $challenge, $plugins));
    }

    /**
     * Including the preset is the fix the finding names.
     */
    public function testThePresetFixesIt(): void
    {
        $preset = Config::load([dirname(__DIR__, 3) . '/presets/challenge-pantheon.yml']);

        $this->assertSame(['provider' => 'altcha', 'cookie_name' => 'STYXKEY_fw_challenge_pass'], $preset['challenge'] ?? null);

        $findings = $this->diagnose('live', ['cookie_name' => $preset['challenge']['cookie_name']]);
        $this->assertSame(Diagnosis::OK, $findings[0]->status);
    }

    /**
     * The real seam reads the environment, then `$_SERVER`.
     */
    public function testTheEnvironmentIsReadFromEitherPlace(): void
    {
        $read = new \ReflectionMethod(Doctor::class, 'environmentValue');
        $doctor = new Doctor([[]]);
        $name = 'FW_TEST_PANTHEON_' . bin2hex(random_bytes(4));

        $this->assertNull($read->invoke($doctor, $name));

        $_SERVER[$name] = 'test';
        $this->assertSame('test', $read->invoke($doctor, $name));
        unset($_SERVER[$name]);

        putenv($name . '=live');
        $this->assertSame('live', $read->invoke($doctor, $name));
        putenv($name);
    }
}
