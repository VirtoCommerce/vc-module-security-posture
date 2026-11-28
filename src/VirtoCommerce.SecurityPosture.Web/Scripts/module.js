// Call this to register your module to main application
var moduleName = 'VirtoCommerce.SecurityPosture';

if (AppDependencies !== undefined) {
    AppDependencies.push(moduleName);
}

angular.module(moduleName, [])
    .config(['$stateProvider',
        function ($stateProvider) {
            $stateProvider
                .state('workspace.SecurityPostureState', {
                    url: '/security-posture',
                    templateUrl: '$(Platform)/Scripts/common/templates/home.tpl.html',
                    controller: [
                        'platformWebApp.bladeNavigationService',
                        function (bladeNavigationService) {
                            var newBlade = {
                                id: 'blade1',
                                controller: 'VirtoCommerce.SecurityPosture.helloWorldController',
                                template: 'Modules/$(VirtoCommerce.SecurityPosture)/Scripts/blades/hello-world.html',
                                isClosingDisabled: true,
                            };
                            bladeNavigationService.showBlade(newBlade);
                        }
                    ]
                });
        }
    ])
    .run(['platformWebApp.mainMenuService', '$state',
        function (mainMenuService, $state) {
            //Register module in main menu
            var menuItem = {
                path: 'browse/security-posture',
                icon: 'fa fa-cube',
                title: 'Security Posture',
                priority: 100,
                action: function () { $state.go('workspace.SecurityPostureState'); },
                permission: 'security-posture:access',
            };
            mainMenuService.addMenuItem(menuItem);
        }
    ]);
