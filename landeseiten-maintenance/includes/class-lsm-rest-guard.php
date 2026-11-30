<?php
/**
 * Keeps the plugin's own REST routes reachable when another plugin blocks the REST API.
 *
 * Security plugins often answer every logged-out REST request with an error, which would
 * also block the platform. LSM routes check the site key themselves, so for them the error
 * is cleared — but only for the route WordPress is really serving, and the request then
 * runs logged out, so a forged request from a logged-in browser gains nothing.
 *
 * @package Landeseiten_Maintenance
 */

if (!defined('ABSPATH')) {
    exit;
}

class LSM_Rest_Guard {

    const PREFIX = '/lsm/v1';

    /**
     * rest_authentication_errors filter (priority 999, after core's cookie check).
     *
     * @param WP_Error|null|bool $result
     * @return WP_Error|null|bool
     */
    public static function filter_auth_errors($result) {
        if (!is_wp_error($result) && $result !== false) {
            return $result;
        }
        if (!self::is_lsm_route(self::current_route())) {
            return $result;
        }

        // The error may be core's failed cookie check, which leaves the cookie user in place.
        wp_set_current_user(0);
        return null;
    }

    /**
     * Whether a REST route is in our namespace: /lsm/v1 itself or anything below it.
     */
    public static function is_lsm_route($route) {
        if (!is_string($route)) {
            return false;
        }
        return $route === self::PREFIX || strpos($route, self::PREFIX . '/') === 0;
    }

    /**
     * The route WordPress is serving (the parsed rest_route query var), or '' outside REST.
     * Deliberately not the raw URL: that can mention /lsm/v1 anywhere.
     */
    private static function current_route() {
        $wp = isset($GLOBALS['wp']) ? $GLOBALS['wp'] : null;
        if (is_object($wp) && isset($wp->query_vars['rest_route']) && is_string($wp->query_vars['rest_route'])) {
            return $wp->query_vars['rest_route'];
        }
        return '';
    }
}
