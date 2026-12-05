rule Betfin_Poker_Malware_GitHub_Supply_Chain 
{ 
    meta: 
        description = "Detects bet-poker-ser supply chain malware" 
        author = "Ben Hopkins" 
        date = "2026-02-06" 
        threat_level = "critical" 
        reference = "https://github.com/Betfin-pro1/bet-poker-ser" 
         
    strings: 
        $vscode_autoexec1 = "runOn\": \"folderOpen\"" nocase 
        $vscode_autoexec2 = "reveal\": \"never\"" nocase 
         
        $blockchain1 = "0x5dbBAA6359C115FB0BCA334b06a1109979063972" nocase 
        $blockchain2 = "getMemo(uint256 transactionId)" nocase 
        $blockchain3 = "bsc-dataseed.bnbchain.org" nocase 
         
        $execution1 = "new Function('require'" nocase 
        $execution2 = "appendNFTAvatar" nocase 
         
        $c2_1 = "163.245.194.2"  
        $c2_2 = "/i/err" nocase 
         
        $config1 = "nftContractAddress" nocase 
        $config2 = "bscRpcUrl" nocase 
         
    condition: 
        (2 of ($vscode_*)) or 
        (2 of ($blockchain_*)) or 
        (all of ($execution_*)) or 
        ($c2_1 and $c2_2) or 
        (all of ($config_*) and any of ($blockchain_*)) 
} 
