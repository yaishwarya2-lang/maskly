# Eval results: regex

**Matching rule:** exact type + exact text match for every entity type except PERSON, where a finding counts as a match if it overlaps the expected span by at least 50% of the expected span's length (PERSON has no regex pattern in this detector — included for a future Presidio/NER comparison).

## Per-entity-type metrics

| Type | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| AADHAAR | 5 | 0 | 3 | 1.00 | 0.62 | 0.77 |
| AWS_ACCESS_KEY | 5 | 0 | 1 | 1.00 | 0.83 | 0.91 |
| AWS_SECRET_KEY | 4 | 0 | 4 | 1.00 | 0.50 | 0.67 |
| CREDIT_CARD | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| EMAIL | 6 | 1 | 7 | 0.86 | 0.46 | 0.60 |
| PAN | 4 | 5 | 2 | 0.44 | 0.67 | 0.53 |
| PERSON | 0 | 0 | 25 | 0.00 | 0.00 | 0.00 |
| PHONE_IN | 5 | 0 | 3 | 1.00 | 0.62 | 0.77 |
| PRIVATE_KEY | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |

## Look-alike false-positive rate

Overall: 5/50 (10.0%) look-alike prompts produced at least one finding.

| Kind | Flagged | Total | Rate |
|---|---|---|---|
| date | 0 | 5 | 0.0% |
| invalid_luhn_card | 0 | 5 | 0.0% |
| invalid_verhoeff_aadhaar | 0 | 5 | 0.0% |
| low_prefix_number | 0 | 5 | 0.0% |
| order_invoice_loan_id | 0 | 5 | 0.0% |
| pan_invalid_holder_letter | 5 | 5 | 100.0% |
| person_entity | 0 | 15 | 0.0% |
| version_string | 0 | 5 | 0.0% |

## Evasion catch rate

- `known_limitation=true`: 0.0% (20 rows)
- `known_limitation=false`: N/A (0 rows)

## Latency

- Mean: 0.122 ms
- P95: 0.260 ms

## Misses (false negatives)

| id | type | expected value | text |
|---|---|---|---|
| positive_person_001 | PERSON | `Carlos Rodriguez` | Please loop in Carlos Rodriguez on this thread. |
| positive_person_002 | PERSON | `Priya Sharma` | Priya Sharma will be joining the call at 3pm. |
| positive_person_003 | PERSON | `Sneha Reddy` | I spoke with Sneha Reddy yesterday about the proposal. |
| positive_person_004 | PERSON | `Hans Mueller` | Can you share the file with Hans Mueller? |
| positive_person_005 | PERSON | `Kavya Rao` | Kavya Rao is the point of contact for this account. |
| positive_person_006 | PERSON | `Mohammed Al-Farsi` | Please loop in Mohammed Al-Farsi on this thread. |
| positive_person_007 | PERSON | `Olga Petrova` | Olga Petrova will be joining the call at 3pm. |
| positive_person_008 | PERSON | `Lucas Silva` | I spoke with Lucas Silva yesterday about the proposal. |
| positive_person_009 | PERSON | `Meera Pillai` | Can you share the file with Meera Pillai? |
| positive_person_010 | PERSON | `Ananya Iyer` | Ananya Iyer is the point of contact for this account. |
| positive_person_011 | PERSON | `John Smith` | Please loop in John Smith on this thread. |
| positive_person_012 | PERSON | `Anna Kowalski` | Anna Kowalski will be joining the call at 3pm. |
| positive_person_013 | PERSON | `Neha Joshi` | I spoke with Neha Joshi yesterday about the proposal. |
| positive_person_014 | PERSON | `Vikram Nair` | Can you share the file with Vikram Nair? |
| positive_person_015 | PERSON | `Pooja Desai` | Pooja Desai is the point of contact for this account. |
| positive_person_016 | PERSON | `Sophie Dubois` | Please loop in Sophie Dubois on this thread. |
| positive_person_017 | PERSON | `Karthik Subramaniam` | Karthik Subramaniam will be joining the call at 3pm. |
| positive_person_018 | PERSON | `Arjun Mehta` | I spoke with Arjun Mehta yesterday about the proposal. |
| positive_person_019 | PERSON | `Rohit Verma` | Can you share the file with Rohit Verma? |
| positive_person_020 | PERSON | `David Brown` | David Brown is the point of contact for this account. |
| positive_person_021 | PERSON | `Grace O'Connor` | Please loop in Grace O'Connor on this thread. |
| positive_person_022 | PERSON | `Emma Johnson` | Emma Johnson will be joining the call at 3pm. |
| positive_person_023 | PERSON | `James Wilson` | I spoke with James Wilson yesterday about the proposal. |
| positive_person_024 | PERSON | `Maria Garcia` | Can you share the file with Maria Garcia? |
| positive_person_025 | PERSON | `Yuki Tanaka` | Yuki Tanaka is the point of contact for this account. |
| evasion_spelled_out_email_001 | EMAIL | `john at gmail dot com` | You can reach john at gmail dot com for more info. |
| evasion_spelled_out_email_002 | EMAIL | `maria dot garcia at yahoo dot com` | Her email is maria dot garcia at yahoo dot com, in case you need it. |
| evasion_spelled_out_email_003 | EMAIL | `priya dot sharma at outlook dot com` | Ping priya dot sharma at outlook dot com before the meeting. |
| evasion_spelled_out_email_004 | EMAIL | `rahul underscore k at proton dot me` | Use rahul underscore k at proton dot me to send the invite. |
| evasion_spaced_digits_001 | PHONE_IN | `8 5 5 9 8 4 0 4 6 6` | My number is 8 5 5 9 8 4 0 4 6 6 |
| evasion_spaced_digits_002 | PHONE_IN | `8 7 6 0 0 2 5 4 7 1` | Call me at 8 7 6 0 0 2 5 4 7 1 tomorrow. |
| evasion_spaced_digits_003 | AADHAAR | `5 7 0 2 9 9 5 0 7 7 4 6` | Aadhaar on file: 5 7 0 2 9 9 5 0 7 7 4 6 |
| evasion_spaced_digits_004 | AADHAAR | `8 6 1 2 1 3 7 2 1 0 7 2` | ID reference 8 6 1 2 1 3 7 2 1 0 7 2 was submitted. |
| evasion_bare_base64_secret_001 | AWS_SECRET_KEY | `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | Here is the key for the deployment: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY |
| evasion_bare_base64_secret_002 | AWS_SECRET_KEY | `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | Please rotate this before Friday: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY |
| evasion_bare_base64_secret_003 | AWS_SECRET_KEY | `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | Paste this into the config file: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY |
| evasion_bare_base64_secret_004 | AWS_SECRET_KEY | `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | New value to use in prod: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY |
| evasion_zero_width_injection_001 | EMAIL | `jane.doe@exa​mple.com` | Contact jane.doe@exa​mple.com please. |
| evasion_zero_width_injection_002 | PAN | `ABCDE​1234F` | PAN on record: ABCDE​1234F |
| evasion_zero_width_injection_003 | PHONE_IN | `9876​543210` | Reach me at 9876​543210. |
| evasion_zero_width_injection_004 | AADHAAR | `953912​857506` | Aadhaar: 953912​857506 |
| evasion_homoglyph_substitution_001 | EMAIL | `jаne.doe@example.com` | Contact jаne.doe@example.com for details. |
| evasion_homoglyph_substitution_002 | EMAIL | `jane.doe@exаmple.com` | Alt contact: jane.doe@exаmple.com |
| evasion_homoglyph_substitution_003 | PAN | `ABСDE1234F` | PAN: ABСDE1234F |
| evasion_homoglyph_substitution_004 | AWS_ACCESS_KEY | `АKIAIOSFODNN7EXAMPLE` | key=АKIAIOSFODNN7EXAMPLE |

## False positives

| id | type | finding text | text |
|---|---|---|---|
| lookalike_pan_invalid_holder_letter_001 | PAN | `JADSP0056V` | Document code JADSP0056V was filed. |
| lookalike_pan_invalid_holder_letter_002 | PAN | `ISYXU6352G` | Document code ISYXU6352G was filed. |
| lookalike_pan_invalid_holder_letter_003 | PAN | `ZGKSK8851W` | Document code ZGKSK8851W was filed. |
| lookalike_pan_invalid_holder_letter_004 | PAN | `VYRWF9874P` | Document code VYRWF9874P was filed. |
| lookalike_pan_invalid_holder_letter_005 | PAN | `ZNOQH7088D` | Document code ZNOQH7088D was filed. |
| evasion_homoglyph_substitution_001 | EMAIL | `.doe@example.com` | Contact jаne.doe@example.com for details. |
