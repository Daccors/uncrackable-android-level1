Java.perform(function () {
	var RootCheck = Java.use("sg.vantagepoint.a.c");
	var DebugCheck = Java.use("sg.vantagepoint.a.b");
	var SecretCheck = Java.use("sg.vantagepoint.a.a");
	
	RootCheck.a.implementation = function () {
	    console.log("\n* c.a() called => we force false");
	    return false;
    };

    RootCheck.b.implementation = function () {
	    console.log("* c.b() called => we force false");
	    return false;
    };

    RootCheck.c.implementation = function () {
	    console.log("* c.c() called => we force false");
	    return false;
    };
    
    DebugCheck.a.implementation = function (context) {
        console.log("* anti-debugger disabled");
        return false;
    };
        
    /*SecretCheck.a.implementation = function(str) {
        console.log("* force validation to true");
        return true;
    };*/
  
    SecretCheck.a.implementation = function(key, cipher) {
        var secret = this.a(key, cipher);
        var secretStr = Java.use("java.lang.String").$new(secret);
        console.log(secretStr);
        return secret;
    };
});
	
