<?php

use PHPUnit\Framework\TestCase;

/**
 * Backups are off fleet-wide until they are rebuilt (roadmap MS2). The old code left a
 * temp folder with a full database dump under uploads when a backup was killed, and a
 * restore unpacked PHP files into uploads and could leave maintenance mode on. With
 * LSM_BACKUP_ENABLED false (the shipped default) creating and restoring answer
 * 410 Gone and never reach the backup code.
 */
class BackupKillSwitchTest extends TestCase {

    protected function setUp(): void {
        LSM_Test_Env::reset();
    }

    public function test_the_shipped_default_is_off() {
        $source = file_get_contents(LSM_PLUGIN_DIR . 'landeseiten-maintenance.php');

        $this->assertSame(1, preg_match("/define\('LSM_BACKUP_ENABLED', (true|false)\);/", $source, $m));
        $this->assertSame('false', $m[1]);
    }

    public function test_creating_a_backup_answers_410_while_backups_are_off() {
        $result = (new LSM_API())->create_backup(new WP_REST_Request(['includes_database' => true]));

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('backups_disabled', $result->get_error_code());
        $this->assertSame(['status' => 410], $result->get_error_data());
    }

    public function test_restoring_a_backup_answers_410_while_backups_are_off() {
        $result = (new LSM_API())->restore_backup(new WP_REST_Request(['backup_file' => 'backup_x.zip']));

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('backups_disabled', $result->get_error_code());
        $this->assertSame(['status' => 410], $result->get_error_data());
    }
}
