<?php

use PHPUnit\Framework\TestCase;

/**
 * LSM_Rest_Guard::filter_auth_errors() runs on rest_authentication_errors at priority 999.
 * It lets the platform reach the plugin's own /lsm/v1 routes when another plugin blocks
 * the REST API, but only for the route WordPress is really serving, and only as a
 * logged-out request (LSM routes check the site key themselves).
 *
 * The bug it replaces: any URL that merely contained "/lsm/v1" (for example in the query
 * string of /wp-json/wp/v2/users) turned every REST auth error into "allowed", so a forged
 * request from a logged-in admin's browser could create users.
 */
class RestGuardTest extends TestCase {

    protected function setUp(): void {
        LSM_Test_Upgrader_Env::reset();
        $_GET    = [];
        $_SERVER['REQUEST_URI'] = '/';
        unset($GLOBALS['wp']);
    }

    protected function tearDown(): void {
        unset($GLOBALS['wp']);
        $_GET = [];
    }

    private function serving(string $route): void {
        $GLOBALS['wp'] = (object) ['query_vars' => ['rest_route' => $route]];
    }

    private function bad_nonce(): WP_Error {
        return new WP_Error('rest_cookie_invalid_nonce', 'Cookie check failed');
    }

    public function test_an_auth_error_on_an_lsm_route_is_cleared_and_the_request_runs_logged_out() {
        $this->serving('/lsm/v1/health');

        $result = LSM_Rest_Guard::filter_auth_errors($this->bad_nonce());

        $this->assertNull($result);
        $this->assertSame(0, LSM_Test_Upgrader_Env::$current_user, 'runs as user 0, never as the cookie user');
    }

    public function test_a_false_result_on_an_lsm_route_is_cleared_too() {
        $this->serving('/lsm/v1/updates/plugins');

        $this->assertNull(LSM_Rest_Guard::filter_auth_errors(false));
        $this->assertSame(0, LSM_Test_Upgrader_Env::$current_user);
    }

    public function test_the_error_stays_on_a_core_route_even_when_the_url_mentions_lsm() {
        $this->serving('/wp/v2/users');
        $_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/users?x=/lsm/v1';
        $_GET['x'] = '/lsm/v1';
        $error = $this->bad_nonce();

        $this->assertSame($error, LSM_Rest_Guard::filter_auth_errors($error));
        $this->assertNull(LSM_Test_Upgrader_Env::$current_user, 'the user is not touched');
    }

    public function test_the_error_stays_when_lsm_appears_later_in_the_route() {
        $this->serving('/wp/v2/users/lsm/v1');
        $error = $this->bad_nonce();

        $this->assertSame($error, LSM_Rest_Guard::filter_auth_errors($error));
    }

    public function test_the_error_stays_on_a_namespace_that_only_starts_like_ours() {
        $this->serving('/lsm/v10/anything');
        $error = $this->bad_nonce();

        $this->assertSame($error, LSM_Rest_Guard::filter_auth_errors($error));
    }

    public function test_the_error_stays_outside_a_rest_request() {
        $_GET['rest_route'] = '/lsm/v1/health';
        $error = $this->bad_nonce();

        $this->assertSame($error, LSM_Rest_Guard::filter_auth_errors($error), 'no served route, so no override');
    }

    public function test_a_result_without_an_error_is_passed_through_untouched() {
        $this->serving('/lsm/v1/health');

        $this->assertNull(LSM_Rest_Guard::filter_auth_errors(null));
        $this->assertTrue(LSM_Rest_Guard::filter_auth_errors(true));
        $this->assertNull(LSM_Test_Upgrader_Env::$current_user, 'a request without an error keeps its user');
    }

    public function test_the_main_plugin_file_uses_the_guard_and_no_longer_matches_raw_urls() {
        $main = file_get_contents(LSM_PLUGIN_DIR . 'landeseiten-maintenance.php');

        $this->assertStringContainsString("require_once LSM_PLUGIN_DIR . 'includes/class-lsm-rest-guard.php';", $main);
        $this->assertStringContainsString('LSM_Rest_Guard::filter_auth_errors($result)', $main);
        $this->assertStringNotContainsString('is_lsm_rest_request', $main, 'the old URL-substring check is gone');
    }

    public function test_route_matching() {
        $this->assertTrue(LSM_Rest_Guard::is_lsm_route('/lsm/v1'));
        $this->assertTrue(LSM_Rest_Guard::is_lsm_route('/lsm/v1/'));
        $this->assertTrue(LSM_Rest_Guard::is_lsm_route('/lsm/v1/sso/token'));
        $this->assertFalse(LSM_Rest_Guard::is_lsm_route(''));
        $this->assertFalse(LSM_Rest_Guard::is_lsm_route('lsm/v1/health'));
        $this->assertFalse(LSM_Rest_Guard::is_lsm_route('/lsm/v1x/health'));
        $this->assertFalse(LSM_Rest_Guard::is_lsm_route('/wp/v2/users?x=/lsm/v1'));
    }
}
