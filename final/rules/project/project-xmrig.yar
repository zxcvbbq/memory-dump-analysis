/*
 * YARA Rule Set
 * Repository Name: SEKOIA
 * Repository: https://github.com/SEKOIA-IO/Community
 * Retrieval Date: 2026-11-22
 * Git Commit: ae52d3fed661f7459c3877fec630e66a1771d5d0
 * Number of Rules: 700
 * Skipped: 0 (age), 42 (quality), 7 (score), 0 (importance)
 *
 * 
 * LICENSE
 * 
 * # Detection Rule License (DRL) 1.1

Permission is hereby granted, free of charge, to any person obtaining a copy of this rule set and associated documentation files (the "Rules"), to deal in the Rules without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Rules, and to permit persons to whom the Rules are furnished to do so, subject to the following conditions:

If you share the Rules (including in modified form), you must retain the following if it is supplied within the Rules:

1. identification of the authors(s) ("author" field) of the Rule and any others designated to receive attribution, in any reasonable manner requested by the Rule author (including by pseudonym if designated).

2. a URI or hyperlink to the Rule set or explicit Rule to the extent reasonably practicable

3. indicate the Rules are licensed under this Detection Rule License, and include the text of, or the URI or hyperlink to, this Detection Rule License to the extent reasonably practicable

If you use the Rules (including in modified form) on data, messages based on matches with the Rules must retain the following if it is supplied within the Rules:

1. identification of the authors(s) ("author" field) of the Rule and any others designated to receive attribution, in any reasonable manner requested by the Rule author (including by pseudonym if designated).

THE RULES ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE RULES OR THE USE OR OTHER DEALINGS IN THE RULES.

 */

rule PROJECT_XMRig_Runtime_Cluster : MEMORY
{
    meta:
        description = "Proximity of XMRig identity, pool protocol and mining statistics in raw memory."
        author = "Sekoia.io; adapted for raw memory by Project 1"
        reference = "https://github.com/SEKOIA-IO/Community"
        source_url = "https://github.com/SEKOIA-IO/Community/blob/ae52d3fed661f7459c3877fec630e66a1771d5d0/yara_rules/miner_lin_xmrig_strings.yar#L1-L36"
        license_url = "https://github.com/SEKOIA-IO/Community/blob/ae52d3fed661f7459c3877fec630e66a1771d5d0/LICENSE.md"
        classification = "TLP:CLEAR"
        scan_context = "memory"
        os = "all"
        purpose = "reference_only"

    strings:
        $name = "XMRig "
        $pool_tcp = "stratum+tcp://"
        $pool_ssl = "stratum+ssl://"
        $stat_good = "shares_good"
        $stat_total = "shares_total"
        $stat_difficulty = "diff_current"
        $stat_hashes = "hashes_total"

    condition:
        $name and any of ($pool*) and 3 of ($stat*) and
        for any of them : (
            for any i in (1..#) : (
                $name in (@[i] .. @[i] + 65535) and
                any of ($pool*) in (@[i] .. @[i] + 65535) and
                3 of ($stat*) in (@[i] .. @[i] + 65535)
            )
        )
}
