rule ZS_Vidar_DeadDrop_Config
{
    meta:
        author = "Ben Hopkins"
        description = "Vidar stealer payload: slot-based config holding a direct C2 and public-profile dead-drop URLs"
        cape_type = "Vidar Payload"
        hash = "0498ab17cbd5a32cfaaa22909f6996668e87d73e6e1b392d3a62871c101deb2f"
  
    strings:
        $steam  = "https://steamcommunity.com/profiles/" ascii
        $tg1    = "https://telegram.me/" ascii
        $tg2    = "https://t.me/" ascii
        $fandom = "wikia.php?controller=UserProfile&method=getUserData" ascii
        $ua_mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:" ascii
  
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and
        $steam and ($tg1 or $tg2) and ($fandom or $ua_mac)
}
