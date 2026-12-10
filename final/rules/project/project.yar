// Detection Rule License 1.1: license text in signature-base.yar.
rule PROJECT_REvil_Opcode_Cluster : MEMORY
{
    meta:
        description = "At least four different REvil opcode patterns start within one 4096-byte window."
        author = "Project 1; opcode patterns by Florian Roth (Nextron Systems)"
        source_url = "https://github.com/Neo23x0/signature-base/blob/78d979eef87786a613659ee82e55abdd45572a78/yara/crime_ransom_revil.yar#L2-L23"
        license_url = "https://github.com/Neo23x0/signature-base/blob/78d979eef87786a613659ee82e55abdd45572a78/LICENSE"
        scan_context = "memory"
        os = "win"
        severity = "medium"
        purpose = "review_candidate"

    strings:
        $op1 = { 0f 8c 74 ff ff ff 33 c0 5f 5e 5b 8b e5 5d c3 8b }
        $op2 = { 8d 85 68 ff ff ff 50 e8 2a fe ff ff 8d 85 68 ff }
        $op3 = { 89 4d f4 8b 4e 0c 33 4e 34 33 4e 5c 33 8e 84 }
        $op4 = { 8d 85 68 ff ff ff 50 e8 05 06 00 00 8d 85 68 ff }
        $op5 = { 8d 85 68 ff ff ff 56 57 ff 75 0c 50 e8 2f }

    condition:
        4 of ($op*) and for any of ($op*) : (
            for any i in (1..#) : (4 of ($op*) in (@[i] .. @[i] + 4095))
        )
}
