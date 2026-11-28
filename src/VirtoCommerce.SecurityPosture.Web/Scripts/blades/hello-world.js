angular.module('VirtoCommerce.SecurityPosture')
    .controller('VirtoCommerce.SecurityPosture.helloWorldController', ['$scope', 'VirtoCommerce.SecurityPosture.webApi', function ($scope, api) {
        var blade = $scope.blade;
        blade.title = 'Security Posture';

        blade.refresh = function () {
            api.get(function (data) {
                blade.title = 'security-posture.blades.hello-world.title';
                blade.data = data.result;
                blade.isLoading = false;
            });
        };

        blade.refresh();
    }]);
