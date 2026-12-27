from core.enrich import enrich, extract_iocs

KEV = {"CVE-2021-44228": {"vulnerabilityName": "Log4Shell", "knownRansomwareCampaignUse": "Known"}}


def test_defanged_url_and_ip_are_found():
    found = extract_iocs("Beacon to hxxp://bad[.]example/a from 203.0.113.7.")
    assert found["url"] == ["http://bad.example/a"]
    assert found["ipv4"] == ["203.0.113.7"]


def test_file_names_and_bad_ips_are_ignored():
    assert extract_iocs("cmd.exe version 999.1.1.1 and 1.2.3.4.5") == {}


def test_internal_and_external_addresses():
    assert enrich("10.0.0.5 to 8.8.8.8", KEV)["ips"] == {"10.0.0.5": "internal", "8.8.8.8": "external"}


def test_known_exploited_cve():
    cves = enrich("cve-2021-44228 and CVE-2000-0001", KEV)["cves"]
    assert [c["known_exploited"] for c in cves] == [False, True]


def test_missing_kev_copy_is_unknown_not_safe():
    assert enrich("CVE-2021-44228", None)["cves"][0]["known_exploited"] is None


def test_attack_suggestion():
    assert ("T1110", "Brute Force") in enrich("50 failed logins for admin", KEV)["attack"]
