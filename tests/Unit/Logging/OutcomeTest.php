<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Logging;

use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Logging\LoggingFactory;
use Kanopi\Firewall\Logging\Outcome;
use Kanopi\Firewall\Storage\ConcurrencyGaugeInterface;
use Kanopi\Firewall\Tarpit\TarpitGate;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\LogRecord;
use Monolog\Logger;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;

/**
 * Every verdict is logged with an `outcome` a query can group by (#490).
 *
 * Built through `Firewall::create()` with real rules, so what is asserted is
 * what an operator's log table would hold. One record per request carries the
 * outcome: a second would make `COUNT(*) GROUP BY outcome` count it twice.
 */
final class OutcomeTest extends AbstractTestCase
{
    private TestHandler $handler;

    private string $tempDir;

    protected function setUp(): void
    {
        parent::setUp();

        $this->handler = new TestHandler(Level::Debug);
        LoggingFactory::setLogger(new Logger('test', [$this->handler]));

        $this->tempDir = sys_get_temp_dir() . '/fw-outcome-' . bin2hex(random_bytes(6));
        mkdir($this->tempDir);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tempDir . '/*') ?: [] as $file) {
            @unlink($file);
        }

        @rmdir($this->tempDir);

        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $global
     * @param array<string, mixed> $rule
     */
    private function firewall(array $global, ?array $rule, array $extra = []): Firewall
    {
        $firewall = Firewall::create([[
            'global' => $global,
            'storage' => [
                'type' => 'Kanopi\\Firewall\\Storage\\FileStorage',
                'config' => ['storage_file' => $this->tempDir . '/blocked.data', 'offense_file' => $this->tempDir . '/offenses.data'],
            ],
            'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'tarpit' => ['max_concurrent' => 5, 'max_seconds' => 30],
            'plugins' => $rule === null ? [] : [$rule + [
                'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
                'enable' => true,
                'config' => ['203.0.113.0/24'],
            ]],
        ] + $extra]);

        // After, not before: building the firewall configures logging from the config.
        LoggingFactory::setLogger(new Logger('test', [$this->handler]));

        return $firewall;
    }

    /**
     * @param array<string, mixed> $metadata
     *
     * @return array<string, mixed>
     */
    private static function rule(string $response, array $metadata = []): array
    {
        return ['response' => $response, 'metadata' => $metadata + ['name' => 'the-rule']];
    }

    private function request(): Request
    {
        $request = Request::create('/checkout', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9']);
        $request->attributes->set('x-request-id', 'outcome-test');

        return $request;
    }

    /**
     * Evaluate, ignoring however this mode refuses.
     *
     * Through `evaluateRequest()`: `evaluate()` skips everything but `exception`
     * mode under the CLI, and `log` mode is half of what is being tested.
     */
    private function evaluate(Firewall $firewall): void
    {
        try {
            (new \ReflectionMethod(Firewall::class, 'evaluateRequest'))->invoke($firewall, $this->request());
        } catch (
            \Kanopi\Firewall\Exception\FirewallBlockedException
            | \Kanopi\Firewall\Exception\ChallengeRequiredException
            | \Kanopi\Firewall\Exception\FirewallRedirectException
        ) {
            // `mode: exception` refuses by throwing, which is the point.
        }
    }

    /**
     * Swap the tarpit gate for one that counts sleeps instead of taking them.
     */
    private function fakeSleep(Firewall $firewall): void
    {
        $storage = (new \ReflectionProperty($firewall, 'storage'))->getValue($firewall);
        $this->assertInstanceOf(ConcurrencyGaugeInterface::class, $storage);

        $gate = new class ($storage, 5, 30) extends TarpitGate {
            protected function sleep(int $seconds): void
            {
            }
        };

        (new \ReflectionProperty($firewall, 'tarpitGate'))->setValue($firewall, $gate);
    }

    /**
     * The records that carry an outcome.
     *
     * @return array<int, LogRecord>
     */
    private function verdicts(): array
    {
        return array_values(array_filter(
            $this->handler->getRecords(),
            static fn(LogRecord $record): bool => array_key_exists(Outcome::KEY, $record->context)
        ));
    }

    /**
     * @return array<string, array{0: string, 1: array<string, mixed>, 2: ?array<string, mixed>}>
     */
    public static function verdictProvider(): array
    {
        return [
            'blocked' => ['blocked', ['mode' => 'exception'], self::rule('block')],
            'would_block' => ['would_block', ['mode' => 'log'], self::rule('block')],
            'challenged' => ['challenged', ['mode' => 'exception'], self::rule('challenge')],
            'would_challenge' => ['would_challenge', ['mode' => 'log'], self::rule('challenge')],
            'redirected' => ['redirected', ['mode' => 'exception'], self::rule('redirect', ['redirect_to' => '/why'])],
            'would_redirect' => ['would_redirect', ['mode' => 'log'], self::rule('redirect', ['redirect_to' => '/why'])],
            'would_hold' => ['would_hold', ['mode' => 'log'], self::rule('tarpit', ['tarpit_seconds' => 3])],
            'marked' => ['marked', ['mode' => 'exception'], self::rule('mark')],
            'recorded' => ['recorded', ['mode' => 'exception'], self::rule('record')],
            'observed' => ['observed', ['mode' => 'exception'], self::rule('block', ['mode' => 'log'])],
            'lockdown' => ['lockdown', ['mode' => 'exception', 'lockdown' => true], null],
            'would_lockdown' => ['would_lockdown', ['mode' => 'log', 'lockdown' => true], null],
        ];
    }

    /**
     * @param array<string, mixed> $global
     * @param array<string, mixed>|null $rule
     */
    #[DataProvider('verdictProvider')]
    public function testEachVerdictCarriesItsOutcomeOnce(string $expected, array $global, ?array $rule): void
    {
        $this->evaluate($this->firewall($global, $rule));

        $this->assertSame([$expected], array_map(
            static fn(LogRecord $record): mixed => $record->context[Outcome::KEY],
            $this->verdicts()
        ));
    }

    /**
     * Every value the firewall writes is one the enum names.
     */
    #[DataProvider('verdictProvider')]
    public function testEveryOutcomeIsInTheVocabulary(string $expected): void
    {
        $this->assertInstanceOf(Outcome::class, Outcome::tryFrom($expected));
    }

    /**
     * An enforced challenge is logged at warning, so the database handler's default keeps it.
     */
    public function testAnEnforcedChallengeIsAWarning(): void
    {
        $this->evaluate($this->firewall(['mode' => 'exception'], self::rule('challenge')));

        $verdicts = $this->verdicts();
        $this->assertCount(1, $verdicts);
        $this->assertSame(Level::Warning, $verdicts[0]->level);
        $this->assertSame('Sending challenge response', $verdicts[0]->message, 'The wording is unchanged: readers still match it.');
    }

    /**
     * A held request carries `held`.
     */
    public function testAHeldRequestCarriesItsOutcome(): void
    {
        $firewall = $this->firewall(['mode' => 'exception'], self::rule('tarpit', ['tarpit_seconds' => 3]));
        $this->fakeSleep($firewall);

        $this->evaluate($firewall);

        $this->assertSame(['held'], array_map(
            static fn(LogRecord $record): mixed => $record->context[Outcome::KEY],
            $this->verdicts()
        ));
    }

    /**
     * A client already on the block list is refused as `blocklist`.
     *
     * The first request is the block; the second never reaches a rule.
     */
    public function testARefusalFromTheBlockListCarriesItsOutcome(): void
    {
        $firewall = $this->firewall(['mode' => 'exception'], self::rule('block'));
        $this->evaluate($firewall);
        $this->handler->clear();

        $this->evaluate($firewall);

        $this->assertSame(['blocklist'], array_map(
            static fn(LogRecord $record): mixed => $record->context[Outcome::KEY],
            $this->verdicts()
        ));
    }

    /**
     * In log mode, the block list's would-be refusal carries `would_blocklist`.
     */
    public function testALogModeBlockListMatchCarriesItsOutcome(): void
    {
        $this->evaluate($this->firewall(['mode' => 'exception'], self::rule('block')));
        $this->handler->clear();

        // The same block list, read by a firewall in log mode.
        $this->evaluate($this->firewall(['mode' => 'log'], null));

        $this->assertSame(['would_blocklist'], array_map(
            static fn(LogRecord $record): mixed => $record->context[Outcome::KEY],
            $this->verdicts()
        ));
    }
}
