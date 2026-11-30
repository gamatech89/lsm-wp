<?php
/**
 * Runs LSM_Actions::update_all_plugins() once against the test fakes and prints the
 * result as JSON. Used by DisabledFunctionsTest in a separate PHP process started with
 * -d disable_functions=..., because a host's disabled functions can't be switched off
 * inside a running process.
 */
require dirname(__DIR__, 2) . '/vendor/autoload.php';
require dirname(__DIR__) . '/bootstrap.php';

LSM_Test_Env::reset();
LSM_Test_Upgrader_Env::reset();
LSM_Test_Env::$http = function ($url, $args) {
    return ['response' => ['code' => 200], 'body' => '<html>ok</html>', 'headers' => []];
};
LSM_Test_Upgrader_Env::$plugin_updates = ['other/other.php' => (object) ['Name' => 'Other']];
LSM_Test_Env::$options['active_plugins'] = ['other/other.php'];
LSM_Test_Env::$options['_site_transient_update_plugins'] = (object) ['response' => []];

$result = LSM_Actions::update_all_plugins();
echo json_encode(['success' => $result['success'], 'updated' => $result['updated']]);
