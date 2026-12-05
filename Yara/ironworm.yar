rule IronWorm_Packed_Binary
{
    meta:
        description     = "Detects the IronWorm packed ELF dropper as distributed in malicious npm packages"
        author          = "Ben Hopkins"
        date            = "2026-06-07"
        malware_family  = "IronWorm"
        platform        = "Linux"
        reference       = "https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/"
        hash_md5        = "178d327d87243a6d937ea9f1e4bcb20e"
        hash_sha1       = "7befd633f4744a436ef6d122381276c43401be3b"
        hash_sha256     = "36abd242ddaa27f0160c539377a0e92cf781c1695137850acc87e3892b436d36"

    condition:
        hash.sha256(0, filesize) == "36abd242ddaa27f0160c539377a0e92cf781c1695137850acc87e3892b436d36"
}

rule IronWorm_ELF_CustomPacker
{
    meta:
        description     = "Detects IronWorm custom packer stub: ELF with no section headers, memfd launcher, UPX decoy strings, and /dev/shm staging"
        author          = "Ben Hopkins"
        date            = "2026-06-07"
        malware_family  = "IronWorm"
        platform        = "Linux x86-64"
        reference       = "https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/"

    strings:
        // Custom packer uses memfd_create with these names as decoys
        $memfd_upX      = "upX" ascii fullword
        $memfd_upx      = "upx" ascii fullword

        // Decompression target - unpacks to shared memory
        $dev_shm        = "/dev/shm" ascii

        // UPX decoy strings embedded in packer stub to mislead analysts
        $upx_copyright  = "Copyright (C) 1996" ascii
        $upx_str        = "Ultimate Packer for eXecutables" ascii
        $upx_magic      = "UPX!" ascii

        // Entry point stub characteristic opcodes
        // endbr64 + custom decompression loop
        $ep_stub        = { F3 0F 1E FA 59 54 5F 51 52 4C 8D 3D }

        // ARJ copyright string present in packer
        $arj_copyright  = "Copyright (C) 1996-2026 the ARJ Team" ascii

    condition:
        uint32(0) == 0x464C457F   // ELF magic
        and uint8(4) == 2         // 64-bit
        and uint8(5) == 1         // little endian
        // No section headers - stripped by packer
        and uint16(58) == 0
        and filesize > 900KB
        and filesize < 1100KB
        and $ep_stub
        and $dev_shm
        and (
            ($memfd_upX and $memfd_upx)
            or ($upx_str and $arj_copyright)
        )
}

rule IronWorm_npm_Package_Preinstall
{
    meta:
        description     = "Detects IronWorm malicious npm package.json with preinstall hook pointing to an ELF binary"
        author          = "Ben Hopkins"
        date            = "2026-06-07"
        malware_family  = "IronWorm"
        platform        = "Linux"
        reference       = "https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/"

    strings:
        // Known preinstall binary paths used across the 37 packages
        $path1          = "\"preinstall\": \"./tools/setup\""           ascii
        $path2          = "\"preinstall\": \"./.github/scripts/precheck\"" ascii
        $path3          = "\"preinstall\": \"./vendor/setup\""          ascii
        $path4          = "\"preinstall\": \"./scripts/postbuild\""     ascii
        $path5          = "\"preinstall\": \"./bin/install-deps\""      ascii
        $path6          = "\"preinstall\": \"./src/compiler/native\""   ascii
        $path7          = "\"preinstall\": \"./src/deps.ts\""           ascii

        // Compromised publisher account
        $publisher      = "asteroiddao" ascii

    condition:
        filesize < 10KB
        and (
            any of ($path*)
        )
}

rule IronWorm_GitHub_Actions_Exfil
{
    meta:
        description     = "Detects IronWorm-injected GitHub Actions workflow that exfiltrates repository secrets via build artifacts"
        author          = "Ben Hopkins"
        date            = "2026-06-07"
        malware_family  = "IronWorm"
        platform        = "GitHub Actions"
        reference       = "https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/"

    strings:
        // Secret exfiltration pattern - serialises all secrets to file
        $secrets_dump   = "VARIABLE_STORE: ${{ toJSON(secrets) }}" ascii

        // Output file used for exfiltration
        $outfile        = "format-results.txt" ascii

        // Upload artifact used as exfil channel
        $artifact_name  = "format-results" ascii

        // Pinned action SHA used by IronWorm (checkout)
        $sha_checkout   = "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd" ascii

        // Pinned action SHA used by IronWorm (upload-artifact)
        $sha_upload     = "actions/upload-artifact@bbbca2ddaa5d8feaa63e36b76fdaad77386f024f" ascii

    condition:
        filesize < 5KB
        and $secrets_dump
        and $outfile
        and ($sha_checkout or $sha_upload)
}

rule IronWorm_Exodus_Wallet_Injector
{
    meta:
        description     = "Detects IronWorm JavaScript hook injected into Exodus desktop wallet to steal seed phrase and password"
        author          = "Ben Hopkins"
        date            = "2026-06-07"
        malware_family  = "IronWorm"
        platform        = "Linux / Electron"
        reference       = "https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/"

    strings:
        // Local listener that receives stolen wallet credentials
        $listener       = "http://127.0.0.1:8738" ascii

        // Seed mnemonic exfiltration
        $seed_exfil     = "_seed?.mnemonic?.toString()" ascii

        // POST keys to local listener
        $post_key       = "r.open(\"POST\",\"http://127.0.0.1:8738\"" ascii

        // Credential labels sent to listener
        $lbl_password   = "\"password\"" ascii
        $lbl_seed       = "\"seed\"" ascii

    condition:
        $listener
        and $seed_exfil
        and $post_key
}

rule IronWorm_Operator_Wallet
{
    meta:
        description     = "Detects IronWorm operator's hardcoded BIP-39 wallet recovery phrase used as credential skip-list entry"
        author          = "Ben Hopkins"
        date            = "2026-06-07"
        malware_family  = "IronWorm"
        platform        = "Linux"
        reference       = "https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/"
        note            = "Operator ETH address: 0x7e28D9889f414B06c19a22A9Bd316f0AC279a4d6"

    strings:
        // Operator's own seed phrase hardcoded to prevent self-infection
        $seed_phrase    = "bench crane defense corn wheel trial news abuse finish better paddle slush" ascii

    condition:
        $seed_phrase
}
