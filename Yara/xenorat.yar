rule XenoRAT_Core {
    meta:
        description = "Detects Xeno RAT via structural patterns"
        author = "Ben Hopkins"
        date = "2026-01-26"
        malware_family = "XenoRAT"
        
    strings:
        // .NET signature
        $dotnet = { 42 53 4A 42 }
        
        // 32-byte array init (AES-256 key)
        $aes_key = { 1F 20 8D ?? ?? ?? 01 25 }
        
        // "-admin" mutex append
        $admin_suffix = { 2D 00 61 00 64 00 6D 00 69 00 6E 00 }
        
    condition:
        uint16(0) == 0x5A4D and
        $dotnet and
        $aes_key and
        $admin_suffix and
        filesize < 50KB
}
