Java.perform(function () {

    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");

    RootBeer.isRooted.implementation = function () {
        console.log("[*] isRooted() → false");
        return false;
    };

    RootBeer.isRootedWithBusyBoxCheck.implementation = function () {
        console.log("[*] isRootedWithBusyBoxCheck() → false");
        return false;
    };

    RootBeer.isRootedWithoutBusyBoxCheck.implementation = function () {
        console.log("[*] isRootedWithoutBusyBoxCheck() → false");
        return false;
    };

    RootBeer.detectTestKeys.implementation = function () {
        console.log("[*] detectTestKeys() → false");
        return false;
    };

    RootBeer.checkForBusyBoxBinary.implementation = function () {
        console.log("[*] checkForBusyBoxBinary() → false");
        return false;
    };

    RootBeer.checkForSuBinary.implementation = function () {
        console.log("[*] checkForSuBinary() → false");
        return false;
    };

    RootBeer.checkSuExists.implementation = function () {
        console.log("[*] checkSuExists() → false");
        return false;
    };

    RootBeer.checkForDangerousProps.implementation = function () {
        console.log("[*] checkForDangerousProps() → false");
        return false;
    };

    RootBeer.checkForRWPaths.implementation = function () {
        console.log("[*] checkForRWPaths() → false");
        return false;
    };

    RootBeer.checkForRootNative.implementation = function () {
        console.log("[*] checkForRootNative() → false");
        return false;
    };

    RootBeer.checkForMagiskBinary.implementation = function () {
        console.log("[*] checkForMagiskBinary() → false");
        return false;
    };

    RootBeer.checkForNativeLibraryReadAccess.implementation = function () {
        console.log("[*] checkForNativeLibraryReadAccess() → false");
        return false;
    };

    RootBeer.canLoadNativeLibrary.implementation = function () {
        console.log("[*] canLoadNativeLibrary() → false");
        return false;
    };

    RootBeer.checkForBinary.overload('java.lang.String').implementation = function (binary) {
        console.log("[*] checkForBinary(" + binary + ") → false");
        return false;
    };

    // Overloaded methods — hook both signatures
    RootBeer.detectRootManagementApps.overload().implementation = function () {
        console.log("[*] detectRootManagementApps() → false");
        return false;
    };

    RootBeer.detectRootManagementApps.overload('[Ljava.lang.String;').implementation = function (apps) {
        console.log("[*] detectRootManagementApps(String[]) → false");
        return false;
    };

    RootBeer.detectPotentiallyDangerousApps.overload().implementation = function () {
        console.log("[*] detectPotentiallyDangerousApps() → false");
        return false;
    };

    RootBeer.detectPotentiallyDangerousApps.overload('[Ljava.lang.String;').implementation = function (apps) {
        console.log("[*] detectPotentiallyDangerousApps(String[]) → false");
        return false;
    };

    RootBeer.detectRootCloakingApps.overload().implementation = function () {
        console.log("[*] detectRootCloakingApps() → false");
        return false;
    };

    RootBeer.detectRootCloakingApps.overload('[Ljava.lang.String;').implementation = function (apps) {
        console.log("[*] detectRootCloakingApps(String[]) → false");
        return false;
    };

    console.log("[*] All RootBeer methods hooked — tap [CHECK ROOT]");
});
