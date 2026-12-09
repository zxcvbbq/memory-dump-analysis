rule PROJECT_Ransomware_File_Artifacts : MEMORY
{
    meta:
        description = "Ransom-note filename and repeated document names with an added extension. Verify their directories with FileScan."
        scan_context = "memory"
        severity = "info"
        reference = "https://attack.mitre.org/techniques/T1486/"
    strings:
        $note = /(?:ryukreadme|(?:how[ _-]*to[ _-]*decrypt|decrypt[ _-]*instructions|(?:recover|restore)[ _-]*(?:your[ _-]*)?files))\.(?:txt|hta|html?)\b/ ascii wide nocase
        $renamed_document = /\.(?:docx?|xlsx?|pptx?|pdf|txt|csv|od[ts]|rtf|jpe?g|png|db|sqlite|zip)\.[a-z0-9]{2,12}\b/ ascii wide nocase
    condition:
        $note and #renamed_document >= 3
}

rule PROJECT_Ransomware_Note_Text : MEMORY
{
    meta:
        description = "Nearby file-encryption, ransom-demand and decryption language. Note text alone is contextual."
        scan_context = "memory"
        severity = "info"
    strings:
        $impact = /(?:your|all|these) files (?:have been|are|were) encrypted|all files on each host|your (?:files|data) (?:has|have) been (?:locked|encrypted)/ ascii wide nocase
        $demand = /(?:pay|payment|amount|purchase|buy|send|paid|cost|ransom)[^\r\n]{0,48}(?:bitcoin|\bbtc\b|\busd\b|monero|\busdt\b|wallet|decrypt)|(?:contact|email|e-mail|write to) us|protonmail\.(?:com|ch)|\.onion/ ascii wide nocase
        $recovery = /decrypt (?:your|the|two|a few|one|all) files|(?:decryptor|decryption key|free decryption|recover your files)/ ascii wide nocase
    condition:
        for any i in (1..#impact) : (
            $demand in (@impact[i]..@impact[i] + 2047) and
            $recovery in (@impact[i]..@impact[i] + 2047)
        )
}
