package com.poc.noteintercept

import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val tv = TextView(this)
        tv.text = "Note Intercept PoC\n\nThis app is passively listening for\n" +
                "infosecadventures.allsafe.action.PROCESS_NOTE\n\n" +
                "Watch logcat with:\nadb logcat -s INTERCEPT:*"
        tv.setPadding(48, 96, 48, 48)
        tv.textSize = 16f
        setContentView(tv)
    }
}
