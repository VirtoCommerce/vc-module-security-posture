angular.module('VirtoCommerce.SecurityPosture')
    .factory('VirtoCommerce.SecurityPosture.webApi', ['$resource', function ($resource) {
        return $resource('api/security-posture');
    }]);
