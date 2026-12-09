/*
 * YARA Rule Set
 * Repository Name: Signature Base
 * Repository: https://github.com/Neo23x0/signature-base
 * Retrieval Date: 2026-11-22
 * Git Commit: 78d979eef87786a613659ee82e55abdd45572a78
 * Number of Rules: 1052
 * Skipped: 2897 (age), 188 (quality), 858 (score), 0 (importance)
 *
 * 
 * LICENSE
 * 
 * # Detection Rule License (DRL) 1.1

Permission is hereby granted, free of charge, to any person obtaining a copy 
of this rule set and associated documentation files (the "Rules"), to deal 
in the Rules without restriction, including without limitation the rights to 
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies 
of the Rules, and to permit persons to whom the Rules are furnished to do so, 
subject to the following conditions:

If you share the Rules (including in modified form), you must retain the 
following if it is supplied within the Rules:

1. identification of the authors(s) ("author" field) of the Rule and any 
   others designated to receive attribution, in any reasonable manner 
   requested by the Rule author (including by pseudonym if designated).

2. a URI or hyperlink to the Rule set or explicit Rule to the extent 
   reasonably practicable

3. indicate the Rules are licensed under this Detection Rule License, and 
   include the text of, or the URI or hyperlink to, this Detection Rule 
   License to the extent reasonably practicable

If you use the Rules (including in modified form) on data, messages based on 
matches with the Rules must retain the following if it is supplied within the 
Rules:

1. identification of the authors(s) ("author" field) of the Rule and any 
   others designated to receive attribution, in any reasonable manner 
   requested by the Rule author (including by pseudonym if designated).

THE RULES ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR 
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, 
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE 
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER 
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, 
OUT OF OR IN CONNECTION WITH THE RULES OR THE USE OR OTHER DEALINGS IN THE 
RULES.

 */

rule SIGNATURE_BASE_APT_MAL_RU_WIN_Snake_Malware_May23_1 : MEMORY
{
	meta:
		description = "Hunting Russian Intelligence Snake Malware"
		author = "Matt Suiche (Magnet Forensics)"
		id = "53d2de3c-350c-5090-84bb-b6cde16a80ad"
		date = "2023-05-10"
		modified = "2025-03-21"
		reference = "https://media.defense.gov/2023/May/09/2003218554/-1/-1/0/JOINT_CSA_HUNTING_RU_INTEL_SNAKE_MALWARE_20230509.PDF"
		source_url = "https://github.com/Neo23x0/signature-base/blob/78d979eef87786a613659ee82e55abdd45572a78/yara/apt_mal_ru_snake_may23.yar#L17-L42"
		license_url = "https://github.com/Neo23x0/signature-base/blob/78d979eef87786a613659ee82e55abdd45572a78/LICENSE"
		logic_hash = "7cff7152259bb17a9b72b91f0fbef220aad2f35a1d2758d7225316a9896bf845"
		score = 70
		quality = 71
		tags = "MEMORY"
		threat_name = "Windows.Malware.Snake"
		scan_context = "memory"
		license = "MIT"

	strings:
		$a = { 25 73 23 31 }
		$b = { 25 73 23 32 }
		$c = { 25 73 23 33 }
		$d = { 25 73 23 34 }
		$e = { 2e 74 6d 70 }
		$g = { 2e 73 61 76 }
		$h = { 2e 75 70 64 }

	condition:
		all of them
}
