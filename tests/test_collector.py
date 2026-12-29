import base64
import unittest

import collector


class CollectorTests(unittest.TestCase):
    def test_decode_feed_plain_and_base64(self) -> None:
        sample = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#Test"
        self.assertEqual(collector.decode_feed(sample), sample)

        b64 = base64.b64encode(sample.encode("utf-8")).decode("ascii")
        self.assertEqual(collector.decode_feed(b64), sample)

        urlsafe = base64.urlsafe_b64encode(sample.encode("utf-8")).decode("ascii").rstrip("=")
        self.assertEqual(collector.decode_feed(urlsafe), sample)

    def test_canonical_normalizes_mixed_case_scheme(self) -> None:
        uri = "  VlEsS://11111111-1111-1111-1111-111111111111@example.com:443#Node  "
        self.assertEqual(
            collector.canonical(uri),
            "vless://11111111-1111-1111-1111-111111111111@example.com:443#Node",
        )

    def test_valid_vless_filters_invalid_and_private_hosts(self) -> None:
        self.assertTrue(
            collector.valid_vless("vless://uuid-123@1.1.1.1:443?security=reality#OK")
        )
        self.assertTrue(
            collector.valid_vless("vless://uuid-123@vpn.example.com:8443?security=tls#OK")
        )
        self.assertFalse(collector.valid_vless("vless://uuid-123@127.0.0.1:443#Loopback"))
        self.assertFalse(collector.valid_vless("vless://uuid-123@192.168.1.1:443#Private"))
        self.assertFalse(collector.valid_vless("vless://uuid-123@localhost:443#Localhost"))
        self.assertFalse(collector.valid_vless("vless://@example.com:443#NoUser"))
        self.assertFalse(collector.valid_vless("vless://uuid-123@example.com#NoPort"))
        self.assertFalse(collector.valid_vless("vmess://uuid-123@example.com:443#WrongScheme"))

    def test_deduplicate_ignores_remark_and_query_order(self) -> None:
        links = [
            "vless://uuid-1@Example.COM:443?security=tls&type=ws#LabelOne",
            "vless://uuid-1@example.com:443?type=ws&security=tls#LabelTwo",
            "vless://uuid-2@example.com:443?type=ws&security=tls#OtherUser",
        ]
        deduped = collector.deduplicate(links)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0], links[0])
        self.assertEqual(deduped[1], links[2])

    def test_extract_links_trims_punctuation(self) -> None:
        text = "Here is (vless://uuid-1@example.com:443?security=tls#A), and 'vless://uuid-2@example.org:8443#B';"
        links = collector.extract_links(text)
        self.assertEqual(
            links,
            [
                "vless://uuid-1@example.com:443?security=tls#A",
                "vless://uuid-2@example.org:8443#B",
            ],
        )


if __name__ == "__main__":
    unittest.main()
