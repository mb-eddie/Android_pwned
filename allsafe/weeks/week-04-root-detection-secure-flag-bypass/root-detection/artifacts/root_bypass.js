Java.perform(function () {

    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");

    // Hook the main detection method
    RootBeer.isRooted.implementation = function () {
        console.log("[*] RootBeer.isRooted() called — returning false");
        return false;
    };

    console.log("[*] RootBeer hook armed — tap [CHECK ROOT]");
});
