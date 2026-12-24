"""Check company names against the routing data that ships with the app."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import companies


class CompanyTests(unittest.TestCase):
    def test_the_networks_of_one_company_are_one_place(self):
        # Two or more networks for each company, by an address in each.
        for name, addresses in {
            "Google": ("8.8.8.8", "34.64.0.1"),
            "Amazon": ("52.94.236.248", "3.80.0.1"),
            "Akamai": ("23.32.0.1", "23.192.0.1", "45.33.32.156"),
            "Cloudflare": ("1.1.1.1", "104.16.0.1"),
            "Microsoft": ("20.70.246.20",), "Apple": ("17.253.144.10",), "Fastly": ("151.101.1.1",),
            "OVH": ("51.38.0.1",), "Telegram": ("149.154.167.50", "91.108.56.100"),
            "Meta (Facebook)": ("157.240.1.1",), "Netflix": ("45.57.0.1",), "Hetzner": ("88.198.0.1",),
        }.items():
            for address in addresses:
                with self.subTest(address=address):
                    self.assertEqual(companies.company(*companies.lookup(address)).name, name)

    def test_a_similar_name_is_another_company(self):
        for number, name in enumerate(("Google Fiber Inc.", "AMAZONET DIGITAL", "Apple Bank for Savings",
                                       "Microsoft Mobile Alliance Internet Services Co., Ltd", "Meta Networks Inc")):
            with self.subTest(name=name):
                self.assertEqual(companies.company(f"as{number}", name).name, name)

    def test_a_registry_handle_is_dropped_and_a_name_is_kept(self):
        for raw, plain in {
            "BT-UK-AS British Telecommunications Limited": "British Telecommunications Limited",
            "VODAFONE_ES VODAFONE ESPANA S.A.U.": "VODAFONE ESPANA S.A.U.",
            "GITHUB GitHub, Inc.": "GitHub, Inc.", "": "AS1",
            "KDDI CORPORATION": "KDDI CORPORATION", "Coca-Cola Company": "Coca-Cola Company", "ACME-AS": "ACME-AS",
        }.items():
            with self.subTest(raw=raw):
                self.assertEqual(companies.company("as1", raw).name, plain)

    def test_a_handle_does_not_hide_a_known_company(self):
        for raw, name in {
            "OVH OVH SAS": "OVH", "YOUTUBE Google Ireland Limited": "Google", "LEASEWEB-NL-AMS-01 LeaseWeb Netherlands B.V.": "Leaseweb",
            "CLOUDFLARESPECTRUM Cloudflare London, LLC": "Cloudflare", "Alibaba (US) Technology Co., Ltd.": "Alibaba",
        }.items():
            with self.subTest(raw=raw):
                self.assertEqual(companies.company("as1", raw).name, name)

    def test_the_same_registered_name_is_one_place(self):
        first, second = (companies.company(key, name) for key, name in (("as1", "Yahoo Holdings Inc."), ("as2", "YH-AS Yahoo Holdings Inc")))
        self.assertEqual(first.key, second.key)
        self.assertNotEqual(companies.company("as1", "").key, companies.company("as2", "").key)

    def test_an_address_without_a_listed_owner(self):
        self.assertEqual(companies.lookup("192.0.2.1"), companies.UNLISTED)


if __name__ == "__main__":
    unittest.main()
