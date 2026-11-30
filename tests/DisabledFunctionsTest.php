<?php

use PHPUnit\Framework\TestCase;

/**
 * Some hosts switch off PHP functions in disable_functions. Since PHP 8 calling one is a
 * fatal "Call to undefined function" that @ does not silence: the client sees the critical
 * error page and WordPress mails them a notice naming our plugin. "Update all plugins"
 * must run on such hosts.
 */
class DisabledFunctionsTest extends TestCase {

    private function run_update_all_plugins(string $disabled): array {
        $cmd = escapeshellarg(PHP_BINARY)
            . ' -d ' . escapeshellarg('disable_functions=' . $disabled)
            . ' ' . escapeshellarg(__DIR__ . '/tools/run-update-all-plugins.php') . ' 2>&1';
        exec($cmd, $out, $code);
        return [$code, implode("\n", $out)];
    }

    public function test_update_all_plugins_runs_when_the_host_disables_time_limit_and_user_abort() {
        [$code, $out] = $this->run_update_all_plugins('set_time_limit,ignore_user_abort');

        $this->assertSame(0, $code, $out);
        $this->assertSame('{"success":true,"updated":["Other"]}', $out);
    }

    public function test_the_runner_works_with_nothing_disabled() {
        [$code, $out] = $this->run_update_all_plugins('');

        $this->assertSame(0, $code, $out);
        $this->assertSame('{"success":true,"updated":["Other"]}', $out);
    }
}
