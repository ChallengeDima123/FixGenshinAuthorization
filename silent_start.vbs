CreateObject("Wscript.Shell").Run """" & Replace(WScript.ScriptFullName, "silent_start.vbs", "watcher.bat") & """", 0, False
