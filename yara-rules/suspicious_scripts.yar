/*
  FILEGUARD AI - Suspicious Scripts Rule Set
  Detects destructive batch commands, obfuscated JS/VBS, and malicious scripting patterns.
*/

rule Destructive_Batch_Commands {
    meta:
        description = "Batch script containing destructive formatting, mass deletion, or Defender disablers"
        threat_level = "CRITICAL"
        category = "Destructive Script"
        author = "FILEGUARD AI Security"
    strings:
        $del1 = "del /f /q /s %systemdrive%\\" nocase
        $del2 = "del /f /s /q c:\\*" nocase
        $del3 = "rd /s /q c:\\" nocase
        $dis1 = "Set-MpPreference -DisableRealtimeMonitoring $true" nocase
        $dis2 = "Set-MpPreference -DisableBehaviorMonitoring $true" nocase
        $dis3 = "net stop WinDefend" nocase
        $dis4 = "sc stop WinDefend" nocase
    condition:
        any of them
}

rule Heavily_Obfuscated_JS {
    meta:
        description = "JavaScript file using heavy unescape, fromCharCode eval loops to conceal payload"
        threat_level = "HIGH"
        category = "Obfuscation"
        author = "FILEGUARD AI Security"
    strings:
        $eval1 = "eval(unescape(" nocase
        $eval2 = "eval(String.fromCharCode(" nocase
        $eval3 = "window[\"eval\"](" nocase
        $eval4 = "document.write(unescape(" nocase
    condition:
        any of them
}

rule Suspicious_VBS_Downloader {
    meta:
        description = "VBScript or WSF file creating MSXML2/WinHttp objects to download executable binaries"
        threat_level = "HIGH"
        category = "Dropper"
        author = "FILEGUARD AI Security"
    strings:
        $obj1 = "MSXML2.XMLHTTP" nocase
        $obj2 = "MSXML2.ServerXMLHTTP" nocase
        $obj3 = "WinHttp.WinHttpRequest" nocase
        $obj4 = "ADODB.Stream" nocase
        $exec1 = "WScript.Shell" nocase
        $exec2 = ".Run " nocase
        $ext1 = ".exe" nocase
        $ext2 = ".dll" nocase
    condition:
        (1 of ($obj*) and $obj4 and $exec1 and $exec2 and 1 of ($ext*))
}
