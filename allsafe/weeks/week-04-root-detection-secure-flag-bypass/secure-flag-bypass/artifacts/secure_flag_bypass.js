Java.perform(function () {

    var FLAG_SECURE = 0x2000;  // = 8192, matches what MainActivity sets

    Java.scheduleOnMainThread(function () {

        // Walk all running activities and clear the flag
        var ActivityThread = Java.use("android.app.ActivityThread");
        var activityThread = ActivityThread.currentActivityThread();
        var activitiesField = activityThread.getClass()
            .getDeclaredField("mActivities");
        activitiesField.setAccessible(true);

        var activities = activitiesField.get(activityThread);
        var values = activities.values().toArray();

        for (var i = 0; i < values.length; i++) {
            try {
                var activityRecord = values[i];
                var activityField = activityRecord.getClass()
                    .getDeclaredField("activity");
                activityField.setAccessible(true);
                var activity = activityField.get(activityRecord);

                if (activity !== null) {
                    activity.getWindow().clearFlags(FLAG_SECURE);
                    console.log("[*] FLAG_SECURE cleared on: " 
                        + activity.getClass().getName());
                }
            } catch (e) {
                console.log("[-] Error on record " + i + ": " + e);
            }
        }
    });

    console.log("[*] Scheduled FLAG_SECURE clear on main thread");
});
