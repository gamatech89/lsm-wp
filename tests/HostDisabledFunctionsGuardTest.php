<?php

use PHPUnit\Framework\TestCase;

/**
 * Hosts switch off some PHP functions in disable_functions. Since PHP 8 calling one is a
 * fatal "Call to undefined function" that @ does not silence (2.9.4 disk_free_space,
 * 2.10.2 set_time_limit / ignore_user_abort / ini_set). Every call in the plugin to a
 * function hosts commonly disable must sit behind function_exists() for that function,
 * on the same line or within the three lines before it.
 */
class HostDisabledFunctionsGuardTest extends TestCase {

    const RISKY = ['ini_set', 'set_time_limit', 'ignore_user_abort', 'disk_free_space', 'disk_total_space',
                   'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen', 'putenv'];

    public function test_every_call_to_a_commonly_disabled_function_is_guarded() {
        $unguarded = [];
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(LSM_PLUGIN_DIR, FilesystemIterator::SKIP_DOTS));

        foreach ($files as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $lines = file($file->getPathname());
            foreach ($lines as $i => $line) {
                $code = preg_replace('~(//|#).*$~', '', $line); // ignore line comments
                foreach (self::RISKY as $fn) {
                    // a call, not a method ("->exec(") or a string/function_exists mention
                    if (!preg_match('/(?<![\w>:$\'"])' . $fn . '\s*\(/', $code)) {
                        continue;
                    }
                    $window = implode('', array_slice($lines, max(0, $i - 3), min(4, $i + 1)));
                    if (strpos($window, "function_exists('" . $fn . "')") === false) {
                        $unguarded[] = str_replace(LSM_PLUGIN_DIR, '', $file->getPathname()) . ':' . ($i + 1) . ' ' . trim($line);
                    }
                }
            }
        }

        $this->assertSame([], $unguarded, "Unguarded calls:\n" . implode("\n", $unguarded));
    }
}
