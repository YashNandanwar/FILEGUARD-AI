/*
  FILEGUARD AI - Executable Heuristics Rule Set
  Detects packers, injection artifacts, and persistence hooks in Windows PE files.
*/

rule UPX_Packed_Executable {
    meta:
        description = "Executable compressed with UPX packer"
        threat_level = "LOW_HEURISTIC"
        category = "Packer"
        author = "FILEGUARD AI Security"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx2 = "UPX!"
        $magic = { 4D 5A } // MZ
    condition:
        $magic at 0 and (2 of ($upx*))
}

rule Process_Injection_APIs {
    meta:
        description = "Contains Windows API imports or strings used for process injection and hollowing"
        threat_level = "MODERATE_HEURISTIC"
        category = "Process Injection"
        author = "FILEGUARD AI Security"
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "QueueUserAPC" ascii wide
        $a5 = "SetThreadContext" ascii wide
        $a6 = "NtUnmapViewOfSection" ascii wide
    condition:
        3 of them
}

rule Windows_Persistence_Registry {
    meta:
        description = "References Windows autostart Run keys for persistence"
        threat_level = "LOW_HEURISTIC"
        category = "Persistence"
        author = "FILEGUARD AI Security"
    strings:
        $reg1 = "CurrentVersion\\Run" nocase ascii wide
        $reg2 = "CurrentVersion\\RunOnce" nocase ascii wide
        $reg3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" nocase ascii wide
    condition:
        any of them
}

rule Anti_Debugging_Techniques {
    meta:
        description = "Executable references common anti-debugging and evasion API calls"
        threat_level = "LOW_HEURISTIC"
        category = "Evasion"
        author = "FILEGUARD AI Security"
    strings:
        $dbg1 = "IsDebuggerPresent" ascii wide
        $dbg2 = "CheckRemoteDebuggerPresent" ascii wide
        $dbg3 = "OutputDebugStringA" ascii wide
        $dbg4 = "NtQueryInformationProcess" ascii wide
    condition:
        3 of them
}
