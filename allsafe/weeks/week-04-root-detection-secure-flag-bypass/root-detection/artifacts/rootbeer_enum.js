Java.perform(function () {
    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
    
    // Print every method name in the class
    RootBeer.class.getDeclaredMethods().forEach(function (method) {
        console.log("[+] " + method.getName() + " → " + method.toString());
    });
});
